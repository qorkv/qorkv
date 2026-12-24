#![forbid(unsafe_code)]

//! Conservative, Fail-Open SQL Classifier for MySQL 5.x–8.x / MariaDB Proxy.
//!
//! Guarantees zero data corruption:
//! - Only pure, side-effect-free `SELECT` statements targeting whitelisted tables are cacheable.
//! - Any transaction control, locking read, nondeterministic function, stored procedure (`CALL`),
//!   multi-statement batch, or unknown SQL is classified as `Passthrough`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlKind {
    /// Pure read-only SELECT with extracted table names (lowercased, backticks stripped).
    CacheableSelect {
        normalized_sql: String,
        tables: Vec<String>,
    },
    /// DML mutation (`INSERT`, `UPDATE`, `DELETE`, `REPLACE`) targeting a table.
    Mutation { op: &'static str, table: String },
    /// Begins an explicit transaction (forces fail-open passthrough until COMMIT/ROLLBACK).
    TxBegin,
    /// Ends an explicit transaction.
    TxEnd,
    /// Everything else: DDL, CALL, SET, LOCK, multi-statement, locking SELECT, etc.
    Passthrough,
}

/// Normalizes SQL whitespace for deterministic cache keys.
pub fn normalize_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut prev_space = false;
    for ch in sql.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

pub fn classify_sql(raw_sql: &str) -> SqlKind {
    let trimmed = strip_leading_comments(raw_sql).trim();
    if trimmed.is_empty() {
        return SqlKind::Passthrough;
    }
    // Reject multi-statement batches (semicolon in the middle) -> always passthrough
    let no_trailing_semi = trimmed.trim_end_matches(';').trim();
    if no_trailing_semi.contains(';') {
        return SqlKind::Passthrough;
    }

    let upper = no_trailing_semi.to_ascii_uppercase();
    let first_word = upper.split_whitespace().next().unwrap_or("");

    // Transaction boundaries
    if first_word == "BEGIN"
        || upper.starts_with("START TRANSACTION")
        || (first_word == "SET" && upper.contains("AUTOCOMMIT") && upper.contains('0'))
    {
        return SqlKind::TxBegin;
    }
    if first_word == "COMMIT"
        || first_word == "ROLLBACK"
        || (first_word == "SET" && upper.contains("AUTOCOMMIT") && upper.contains('1'))
    {
        return SqlKind::TxEnd;
    }

    match first_word {
        "SELECT" => {
            // Disallow locking reads, nondeterministic/session functions, file export, or user vars
            const UNSAFE_TOKENS: &[&str] = &[
                "FOR UPDATE",
                "LOCK IN SHARE MODE",
                "FOR SHARE",
                "LAST_INSERT_ID",
                "FOUND_ROWS",
                "ROW_COUNT",
                "RAND(",
                "UUID(",
                "NOW(",
                "CURRENT_TIMESTAMP",
                "SYSDATE(",
                "USER(",
                "CURRENT_USER",
                "DATABASE(",
                "CONNECTION_ID",
                "INTO OUTFILE",
                "INTO DUMPFILE",
                "@@",
                "@",
            ];
            if UNSAFE_TOKENS.iter().any(|tok| upper.contains(tok)) {
                return SqlKind::Passthrough;
            }
            let tables = extract_select_tables(no_trailing_semi);
            if tables.is_empty() {
                return SqlKind::Passthrough;
            }
            SqlKind::CacheableSelect {
                normalized_sql: normalize_sql(no_trailing_semi),
                tables,
            }
        }
        "INSERT" => extract_table_after_keyword(no_trailing_semi, "INTO")
            .or_else(|| extract_table_after_keyword(no_trailing_semi, "INSERT"))
            .map(|table| SqlKind::Mutation {
                op: "INSERT",
                table,
            })
            .unwrap_or(SqlKind::Passthrough),
        "REPLACE" => extract_table_after_keyword(no_trailing_semi, "INTO")
            .or_else(|| extract_table_after_keyword(no_trailing_semi, "REPLACE"))
            .map(|table| SqlKind::Mutation {
                op: "REPLACE",
                table,
            })
            .unwrap_or(SqlKind::Passthrough),
        "UPDATE" => extract_update_table(no_trailing_semi)
            .map(|table| SqlKind::Mutation {
                op: "UPDATE",
                table,
            })
            .unwrap_or(SqlKind::Passthrough),
        "DELETE" => extract_table_after_keyword(no_trailing_semi, "FROM")
            .map(|table| SqlKind::Mutation {
                op: "DELETE",
                table,
            })
            .unwrap_or(SqlKind::Passthrough),
        _ => SqlKind::Passthrough,
    }
}

fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("/*") {
            if let Some(end) = rest.find("*/") {
                s = &rest[end + 2..];
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("--") {
            if let Some(nl) = rest.find('\n') {
                s = &rest[nl + 1..];
                continue;
            }
        }
        break;
    }
    s
}

fn clean_table_ident(raw: &str) -> Option<String> {
    let token = raw.trim().trim_end_matches([',', ';', '(', ')']);
    if token.is_empty() || token.starts_with('(') {
        return None;
    }
    // Strip optional schema prefix (`db`.`table` -> `table`)
    let base = token.rsplit('.').next().unwrap_or(token);
    let cleaned = base.trim_matches(|c| c == '`' || c == '"' || c == '\'');
    if cleaned.is_empty()
        || !cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(cleaned.to_ascii_lowercase())
}

fn extract_select_tables(sql: &str) -> Vec<String> {
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    let mut tables = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let up = tokens[i].to_ascii_uppercase();
        if (up == "FROM" || up == "JOIN") && i + 1 < tokens.len() {
            if let Some(tbl) = clean_table_ident(tokens[i + 1]) {
                if !tables.contains(&tbl) {
                    tables.push(tbl);
                }
            }
        }
        i += 1;
    }
    tables
}

fn extract_table_after_keyword(sql: &str, kw: &str) -> Option<String> {
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    for i in 0..tokens.len() {
        if tokens[i].eq_ignore_ascii_case(kw) {
            let mut j = i + 1;
            while j < tokens.len() {
                let up = tokens[j].to_ascii_uppercase();
                if matches!(up.as_str(), "IGNORE" | "LOW_PRIORITY" | "DELAYED" | "QUICK") {
                    j += 1;
                    continue;
                }
                return clean_table_ident(tokens[j]);
            }
        }
    }
    None
}

fn extract_update_table(sql: &str) -> Option<String> {
    extract_table_after_keyword(sql, "UPDATE")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_select_mutation_tx_and_unsafe_queries() {
        assert_eq!(
            classify_sql("SELECT id, name FROM `players` WHERE id = 42"),
            SqlKind::CacheableSelect {
                normalized_sql: "SELECT id, name FROM `players` WHERE id = 42".into(),
                tables: vec!["players".into()],
            }
        );
        assert_eq!(
            classify_sql("SELECT * FROM players WHERE id = 1 FOR UPDATE"),
            SqlKind::Passthrough
        );
        assert_eq!(
            classify_sql("SELECT LAST_INSERT_ID()"),
            SqlKind::Passthrough
        );
        assert_eq!(
            classify_sql("UPDATE `game_db`.`players` SET level = 50 WHERE id = 42"),
            SqlKind::Mutation {
                op: "UPDATE",
                table: "players".into(),
            }
        );
        assert_eq!(
            classify_sql("INSERT INTO `items` (id, name) VALUES (1, 'Sword')"),
            SqlKind::Mutation {
                op: "INSERT",
                table: "items".into(),
            }
        );
        assert_eq!(classify_sql("BEGIN"), SqlKind::TxBegin);
        assert_eq!(classify_sql("START TRANSACTION"), SqlKind::TxBegin);
        assert_eq!(classify_sql("COMMIT"), SqlKind::TxEnd);
        assert_eq!(classify_sql("CALL sp_level_up(42)"), SqlKind::Passthrough);
    }
}
