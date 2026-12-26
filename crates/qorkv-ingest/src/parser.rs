#![forbid(unsafe_code)]

//! Pure-Rust O(1)-RAM streaming XML item extractor & canonical product normalizer.
//!
//! Reads arbitrarily large XML feeds (hundreds of MBs / 500K+ products) in fixed-size
//! buffers without building a DOM tree, handles `<![CDATA[...]]>`, XML entities,
//! namespaced tags (`<g:id>`, `<g:price>`), and computes deterministic SHA-256 delta hashes.

use crate::profile::XmlFeedProfile;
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub delta_hash: String,
}

/// Streams `<item_tag>...</item_tag>` blocks from any `BufRead` source in O(1) RAM
/// and invokes `on_product` for every valid normalized `CanonicalProduct`.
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
                    if let Some(prod) = parse_item_block(&item_buf, profile) {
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

/// Extracts flat child `<tag>value</tag>` pairs from a single product XML block.
fn extract_fields(block: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = block.as_bytes();
    let mut i = 0;
    let n = bytes.len();

    // Skip the outer opening tag `<item ...>`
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
                map.entry(tag_name.to_ascii_lowercase()).or_insert(cleaned);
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

fn lookup_field<'a>(
    extracted: &'a HashMap<String, String>,
    profile: &XmlFeedProfile,
    canonical: &str,
) -> Option<&'a str> {
    let candidates = profile.fields.get(canonical)?;
    for cand in candidates {
        if let Some(v) = extracted.get(&cand.to_ascii_lowercase()) {
            return Some(v.as_str());
        }
    }
    None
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
    // Handle European `1.250,50` vs US `1,250.50`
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

fn parse_item_block(block: &str, profile: &XmlFeedProfile) -> Option<CanonicalProduct> {
    let extracted = extract_fields(block);
    let sku = lookup_field(&extracted, profile, "sku")?.trim().to_string();
    if sku.is_empty() {
        return None;
    }
    let title = lookup_field(&extracted, profile, "title")
        .unwrap_or(&sku)
        .to_string();

    let raw_price = lookup_field(&extracted, profile, "price").unwrap_or("0");
    let (base_price, detected_cur) = parse_price_and_currency(raw_price, &profile.default_currency);
    let price = ((base_price * profile.price_multiplier) * 100.0).round() / 100.0;
    let currency = lookup_field(&extracted, profile, "currency")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or(detected_cur);

    let sale_price = lookup_field(&extracted, profile, "sale_price").and_then(|s| {
        let (p, _) = parse_price_and_currency(s, &currency);
        if p > 0.0 {
            Some(((p * profile.price_multiplier) * 100.0).round() / 100.0)
        } else {
            None
        }
    });

    let stock = if let Some(s) = lookup_field(&extracted, profile, "stock") {
        s.trim().parse::<i64>().unwrap_or(0)
    } else if let Some(avail) = lookup_field(&extracted, profile, "availability") {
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

    let category = lookup_field(&extracted, profile, "category").map(ToString::to_string);
    let brand = lookup_field(&extracted, profile, "brand").map(ToString::to_string);
    let barcode = lookup_field(&extracted, profile, "barcode").map(ToString::to_string);
    let image = lookup_field(&extracted, profile, "image").map(ToString::to_string);
    let url = lookup_field(&extracted, profile, "url").map(ToString::to_string);

    // Deterministic SHA-256 delta fingerprint (16 hex chars = 64 bits collision-resistant per SKU)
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
        url,
        delta_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn streams_google_merchant_xml_with_cdata_and_namespaces() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:g="http://base.google.com/ns/1.0">
  <channel>
    <item>
      <g:id>SKU-1001</g:id>
      <g:title><![CDATA[Brake Pad Set & Rotor]]></g:title>
      <g:price>149.90 EUR</g:price>
      <g:availability>in_stock</g:availability>
      <g:brand>Bosch</g:brand>
      <g:product_type>Auto Parts &gt; Brakes</g:product_type>
    </item>
    <item>
      <g:id>SKU-1002</g:id>
      <g:title>Air Filter</g:title>
      <g:price>24,50 TRY</g:price>
      <g:availability>out_of_stock</g:availability>
    </item>
  </channel>
</rss>"#;
        let mut prof = XmlFeedProfile::builtin_generic();
        prof.item_tag = "item".into();
        let mut items = Vec::new();
        let n = stream_xml_products(Cursor::new(xml), &prof, |p| {
            items.push(p);
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(items[0].sku, "SKU-1001");
        assert_eq!(items[0].title, "Brake Pad Set & Rotor");
        assert!((items[0].price - 149.90).abs() < 0.001);
        assert_eq!(items[0].currency, "EUR");
        assert_eq!(items[0].stock, 1);
        assert_eq!(items[0].category.as_deref(), Some("Auto Parts > Brakes"));
        assert_eq!(items[1].sku, "SKU-1002");
        assert!((items[1].price - 24.50).abs() < 0.001);
        assert_eq!(items[1].currency, "TRY");
        assert_eq!(items[1].stock, 0);
    }
}
