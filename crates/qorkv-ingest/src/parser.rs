#![forbid(unsafe_code)]

//! Pure-Rust O(1)-RAM streaming catalog parser for XML, CSV, and JSONL feeds.
//!
//! - Streams arbitrarily large XML, CSV (RFC 4180), or JSONL files without loading into DOM.
//! - Extracts multiple product images (`images: Vec<String>`) across repeated XML tags.
//! - Applies tiered pricing, VAT, and psychological `.90`/`.99` rounding.
//! - Computes deterministic 64-bit SHA-256 delta hashes per SKU.

use crate::profile::{FeedFormat, XmlFeedProfile};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::BufRead;

#[derive(Debug, Clone, Serialize)]
pub struct CanonicalProduct {
    pub feed_id: String,
    pub sku: String,
    pub title: String,
    pub price: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sale_price: Option<f64>,
    pub stock: i64,
    pub currency: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub barcode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub delta_hash: String,
}

/// Dispatches O(1)-RAM streaming parser according to `profile.format` (`xml`, `csv`, `jsonl`).
pub fn stream_products<R, F>(
    reader: R,
    profile: &XmlFeedProfile,
    on_product: F,
) -> Result<usize, String>
where
    R: BufRead,
    F: FnMut(CanonicalProduct) -> Result<(), String>,
{
    match profile.format {
        FeedFormat::Xml => stream_xml_products(reader, profile, on_product),
        FeedFormat::Csv => stream_csv_products(reader, profile, on_product),
        FeedFormat::Jsonl => stream_jsonl_products(reader, profile, on_product),
    }
}

/// Streams `<item_tag>...</item_tag>` blocks from any `BufRead` XML source in O(1) RAM.
pub fn stream_xml_products<R, F>(
    reader: R,
    profile: &XmlFeedProfile,
    mut on_product: F,
) -> Result<usize, String>
where
    R: BufRead,
    F: FnMut(CanonicalProduct) -> Result<(), String>,
{
    let open_prefix = format!("<{}", profile.item_tag);
    let close_tag = format!("</{}>", profile.item_tag);

    let mut in_item = false;
    let mut item_buf = String::with_capacity(4096);
    let mut count = 0usize;

    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("XML read error: {e}"))?;
        let mut cursor = line.as_str();

        while !cursor.is_empty() {
            if !in_item {
                if let Some(pos) = find_open_tag(cursor, &open_prefix) {
                    in_item = true;
                    item_buf.clear();
                    cursor = &cursor[pos..];
                } else {
                    break;
                }
            }

            if in_item {
                if let Some(end_pos) = cursor.find(&close_tag) {
                    let end_idx = end_pos + close_tag.len();
                    item_buf.push_str(&cursor[..end_idx]);
                    let extracted = extract_xml_fields(&item_buf);
                    if let Some(prod) = normalize_record(&extracted, profile) {
                        on_product(prod)?;
                        count += 1;
                    }
                    item_buf.clear();
                    in_item = false;
                    cursor = &cursor[end_idx..];
                } else {
                    item_buf.push_str(cursor);
                    item_buf.push('\n');
                    break;
                }
            }
        }
    }

    Ok(count)
}

/// Streams RFC 4180 CSV rows (e.g. Shopify / WooCommerce / ERP exports) in O(1) RAM.
pub fn stream_csv_products<R, F>(
    reader: R,
    profile: &XmlFeedProfile,
    mut on_product: F,
) -> Result<usize, String>
where
    R: BufRead,
    F: FnMut(CanonicalProduct) -> Result<(), String>,
{
    let delim = profile.csv_delimiter;
    let mut lines = reader.lines();
    let Some(header_res) = lines.next() else {
        return Ok(0);
    };
    let header_line = header_res.map_err(|e| format!("CSV header read error: {e}"))?;
    let clean_header = header_line.trim_start_matches('\u{feff}');
    let headers: Vec<String> = parse_csv_line(clean_header, delim)
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let mut count = 0usize;
    for line_res in lines {
        let line = line_res.map_err(|e| format!("CSV read error: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_csv_line(&line, delim);
        let mut extracted: HashMap<String, Vec<String>> = HashMap::with_capacity(headers.len());
        for (h, val) in headers.iter().zip(cols) {
            let trimmed = val.trim();
            if !h.is_empty() && !trimmed.is_empty() {
                extracted
                    .entry(h.clone())
                    .or_default()
                    .push(trimmed.to_string());
            }
        }
        if let Some(prod) = normalize_record(&extracted, profile) {
            on_product(prod)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Streams NDJSON / JSONL product feeds (one JSON object per line) in O(1) RAM.
pub fn stream_jsonl_products<R, F>(
    reader: R,
    profile: &XmlFeedProfile,
    mut on_product: F,
) -> Result<usize, String>
where
    R: BufRead,
    F: FnMut(CanonicalProduct) -> Result<(), String>,
{
    let mut count = 0usize;
    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("JSONL read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            continue;
        };
        let mut extracted: HashMap<String, Vec<String>> = HashMap::with_capacity(map.len());
        for (k, v) in map {
            let key = k.to_ascii_lowercase();
            match v {
                serde_json::Value::String(s) if !s.trim().is_empty() => {
                    extracted.entry(key).or_default().push(s.trim().to_string());
                }
                serde_json::Value::Number(n) => {
                    extracted.entry(key).or_default().push(n.to_string());
                }
                serde_json::Value::Bool(b) => {
                    extracted.entry(key).or_default().push(b.to_string());
                }
                serde_json::Value::Array(arr) => {
                    for elem in arr {
                        if let serde_json::Value::String(s) = elem {
                            if !s.trim().is_empty() {
                                extracted.entry(key.clone()).or_default().push(s);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(prod) = normalize_record(&extracted, profile) {
            on_product(prod)?;
            count += 1;
        }
    }
    Ok(count)
}

fn parse_csv_line(line: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                cur.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if c == delim && !in_quotes {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

fn find_open_tag(haystack: &str, open_prefix: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(open_prefix) {
        let abs = offset + pos;
        let next_idx = abs + open_prefix.len();
        let valid_boundary = haystack[next_idx..]
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c.is_whitespace() || c == '/');
        if valid_boundary {
            return Some(abs);
        }
        offset = next_idx;
    }
    None
}

/// Extracts child `<tag>value</tag>` pairs from a single XML product block, preserving
/// repeated tags (e.g. multiple `<image>` or `<g:additional_image_link>` values).
fn extract_xml_fields(block: &str) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let bytes = block.as_bytes();
    let mut i = 0;
    let n = bytes.len();

    if let Some(first_gt) = block.find('>') {
        i = first_gt + 1;
    }

    while i < n {
        let Some(lt_rel) = block[i..].find('<') else {
            break;
        };
        let lt = i + lt_rel;
        if block[lt..].starts_with("</") {
            if let Some(gt_rel) = block[lt..].find('>') {
                i = lt + gt_rel + 1;
                continue;
            }
            break;
        }
        if block[lt..].starts_with("<!--") {
            if let Some(end_c) = block[lt..].find("-->") {
                i = lt + end_c + 3;
                continue;
            }
            break;
        }
        let Some(gt_rel) = block[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let tag_header = &block[lt + 1..gt];
        if tag_header.ends_with('/') {
            i = gt + 1;
            continue;
        }
        let tag_name = tag_header.split_whitespace().next().unwrap_or("").trim();
        if tag_name.is_empty() {
            i = gt + 1;
            continue;
        }

        let close_needle = format!("</{tag_name}>");
        if let Some(close_rel) = block[gt + 1..].find(&close_needle) {
            let raw_val = &block[gt + 1..gt + 1 + close_rel];
            let cleaned = decode_xml_text(raw_val);
            if !cleaned.is_empty() {
                map.entry(tag_name.to_ascii_lowercase())
                    .or_default()
                    .push(cleaned);
            }
            i = gt + 1 + close_rel + close_needle.len();
        } else {
            i = gt + 1;
        }
    }

    map
}

fn decode_xml_text(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = if let Some(rest) = trimmed.strip_prefix("<![CDATA[") {
        rest.strip_suffix("]]>").unwrap_or(rest).trim()
    } else {
        trimmed
    };
    if !inner.contains('&') {
        return inner.to_string();
    }
    inner
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn lookup_first<'a>(
    extracted: &'a HashMap<String, Vec<String>>,
    profile: &XmlFeedProfile,
    canonical: &str,
) -> Option<&'a str> {
    let candidates = profile.fields.get(canonical)?;
    for cand in candidates {
        if let Some(vals) = extracted.get(&cand.to_ascii_lowercase()) {
            if let Some(first) = vals.first() {
                return Some(first.as_str());
            }
        }
    }
    None
}

fn lookup_all(
    extracted: &HashMap<String, Vec<String>>,
    profile: &XmlFeedProfile,
    canonical: &str,
) -> Vec<String> {
    let Some(candidates) = profile.fields.get(canonical) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cand in candidates {
        if let Some(vals) = extracted.get(&cand.to_ascii_lowercase()) {
            for v in vals {
                if !out.contains(v) {
                    out.push(v.clone());
                }
            }
        }
    }
    out
}

/// Parses price strings like `"129.90 USD"`, `"1.250,50 TRY"`, `"49.99"`.
fn parse_price_and_currency(raw: &str, default_currency: &str) -> (f64, String) {
    let mut num_buf = String::new();
    let mut cur_buf = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_digit() || ch == '.' || ch == ',' {
            num_buf.push(ch);
        } else if ch.is_ascii_alphabetic() {
            cur_buf.push(ch.to_ascii_uppercase());
        }
    }
    let normalized = match (num_buf.rfind('.'), num_buf.rfind(',')) {
        (Some(dot), Some(comma)) if comma > dot => num_buf.replace('.', "").replace(',', "."),
        (Some(dot), Some(comma)) if dot > comma => num_buf.replace(',', ""),
        (None, Some(_)) => num_buf.replace(',', "."),
        _ => num_buf,
    };
    let price = normalized.parse::<f64>().unwrap_or(0.0);
    let currency = if cur_buf.len() == 3 {
        cur_buf
    } else {
        default_currency.to_string()
    };
    (price, currency)
}

fn normalize_record(
    extracted: &HashMap<String, Vec<String>>,
    profile: &XmlFeedProfile,
) -> Option<CanonicalProduct> {
    let sku = lookup_first(extracted, profile, "sku")?.trim().to_string();
    if sku.is_empty() {
        return None;
    }
    let title = lookup_first(extracted, profile, "title")
        .unwrap_or(&sku)
        .to_string();

    let raw_price = lookup_first(extracted, profile, "price").unwrap_or("0");
    let (base_price, detected_cur) = parse_price_and_currency(raw_price, &profile.default_currency);
    let price = profile.apply_pricing(base_price);
    let currency = lookup_first(extracted, profile, "currency")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or(detected_cur);

    let sale_price = lookup_first(extracted, profile, "sale_price").and_then(|s| {
        let (p, _) = parse_price_and_currency(s, &currency);
        if p > 0.0 {
            Some(profile.apply_pricing(p))
        } else {
            None
        }
    });

    let stock = if let Some(s) = lookup_first(extracted, profile, "stock") {
        s.trim().parse::<i64>().unwrap_or(0)
    } else if let Some(avail) = lookup_first(extracted, profile, "availability") {
        let low = avail.to_ascii_lowercase();
        if low.contains("in_stock") || low.contains("in stock") || low == "true" || low == "1" {
            1
        } else {
            0
        }
    } else {
        0
    };

    if profile.skip_zero_stock && stock <= 0 {
        return None;
    }

    let category = lookup_first(extracted, profile, "category").map(ToString::to_string);
    let brand = lookup_first(extracted, profile, "brand").map(ToString::to_string);
    let barcode = lookup_first(extracted, profile, "barcode").map(ToString::to_string);
    let images = lookup_all(extracted, profile, "image");
    let image = images.first().cloned();
    let url = lookup_first(extracted, profile, "url").map(ToString::to_string);

    let mut h = Sha256::new();
    h.update(sku.as_bytes());
    h.update(b"|");
    h.update(title.as_bytes());
    h.update(b"|");
    h.update(format!("{price:.2}").as_bytes());
    h.update(b"|");
    if let Some(sp) = sale_price {
        h.update(format!("{sp:.2}").as_bytes());
    }
    h.update(b"|");
    h.update(stock.to_string().as_bytes());
    h.update(b"|");
    h.update(currency.as_bytes());
    if let Some(c) = &category {
        h.update(b"|");
        h.update(c.as_bytes());
    }
    if let Some(b) = &brand {
        h.update(b"|");
        h.update(b.as_bytes());
    }
    let digest = h.finalize();
    let delta_hash = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    );

    Some(CanonicalProduct {
        feed_id: profile.feed_id.clone(),
        sku,
        title,
        price,
        sale_price,
        stock,
        currency,
        category,
        brand,
        barcode,
        image,
        images,
        url,
        delta_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::PricingRule;
    use std::io::Cursor;

    #[test]
    fn streams_google_merchant_xml_with_multi_images_and_tiered_pricing() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:g="http://base.google.com/ns/1.0">
  <channel>
    <item>
      <g:id>SKU-1001</g:id>
      <g:title><![CDATA[Brake Pad Set & Rotor]]></g:title>
      <g:price>100.00 EUR</g:price>
      <g:availability>in_stock</g:availability>
      <g:brand>Bosch</g:brand>
      <g:product_type>Auto Parts &gt; Brakes</g:product_type>
      <g:image_link>https://cdn.example.com/1.jpg</g:image_link>
      <g:additional_image_link>https://cdn.example.com/2.jpg</g:additional_image_link>
    </item>
  </channel>
</rss>"#;
        let mut prof = XmlFeedProfile::builtin_generic();
        prof.item_tag = "item".into();
        prof.pricing_rules.push(PricingRule {
            min_price: 0.0,
            max_price: Some(200.0),
            multiplier: 1.25,
            fixed_markup: 0.0,
        });
        prof.round_ending = Some(0.90);

        let mut items = Vec::new();
        let n = stream_products(Cursor::new(xml), &prof, |p| {
            items.push(p);
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 1);
        assert!((items[0].price - 125.90).abs() < 0.001);
        assert_eq!(items[0].images.len(), 2);
        assert_eq!(
            items[0].image.as_deref(),
            Some("https://cdn.example.com/1.jpg")
        );
    }

    #[test]
    fn streams_shopify_csv_and_jsonl_feeds() {
        let csv = "Variant SKU,Title,Variant Price,Variant Inventory Qty,Vendor\n\
                   SHP-01,\"Cotton Shirt, Blue\",29.90,14,Acme\n\
                   SHP-02,Canvas Cap,15.00,0,Acme\n";
        let mut prof = XmlFeedProfile::builtin_generic();
        prof.format = FeedFormat::Csv;
        prof.fields.insert("sku".into(), vec!["variant sku".into()]);
        prof.fields
            .insert("price".into(), vec!["variant price".into()]);
        prof.fields
            .insert("stock".into(), vec!["variant inventory qty".into()]);
        prof.fields.insert("brand".into(), vec!["vendor".into()]);

        let mut out = Vec::new();
        let n = stream_products(Cursor::new(csv), &prof, |p| {
            out.push(p);
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0].sku, "SHP-01");
        assert_eq!(out[0].title, "Cotton Shirt, Blue");
        assert_eq!(out[0].stock, 14);

        let jsonl = r#"{"sku":"J-1","title":"JSON Item","price":42.5,"stock":9,"brand":"Global"}"#;
        let mut jprof = XmlFeedProfile::builtin_generic();
        jprof.format = FeedFormat::Jsonl;
        let mut jout = Vec::new();
        let jn = stream_products(Cursor::new(jsonl), &jprof, |p| {
            jout.push(p);
            Ok(())
        })
        .unwrap();
        assert_eq!(jn, 1);
        assert_eq!(jout[0].sku, "J-1");
        assert!((jout[0].price - 42.5).abs() < 0.001);
    }
}
