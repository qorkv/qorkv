#![forbid(unsafe_code)]

//! Declarative YAML / JSON / TOML XML feed mapping profiles for any e-commerce platform.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XmlFeedProfile {
    /// Logical feed identifier used for delta-hash namespace (`<tenant>:feed:<feed_id>:h:<sku>`).
    pub feed_id: String,
    /// Work-Stealing queue pool name (`QOR.QUEUE.WPUSH <pool> <worker_lane> <batch_json>`).
    #[serde(default = "default_pool")]
    pub pool: String,
    /// Worker lane name (e.g. `supplier_alpha`, `google_feed`). Idle workers steal from busy lanes.
    #[serde(default = "default_lane")]
    pub worker_lane: String,
    /// Repeating XML element name representing a single product (e.g. `item`, `product`, `urun`, `entry`).
    #[serde(default = "default_item_tag")]
    pub item_tag: String,
    /// Number of changed canonical products packed into one Work-Stealing queue batch.
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Optional multiplier applied to parsed numeric prices (e.g. `1.15` for +15% margin).
    #[serde(default = "default_one")]
    pub price_multiplier: f64,
    /// Optional default currency code if not present in the XML item (e.g. `USD`, `EUR`, `TRY`).
    #[serde(default = "default_currency")]
    pub default_currency: String,
    /// Skip items whose parsed stock quantity is `<= 0`.
    #[serde(default)]
    pub skip_zero_stock: bool,
    /// Delta-hash TTL in seconds inside QorKV (default 7 days = 604800s).
    #[serde(default = "default_hash_ttl")]
    pub delta_hash_ttl_secs: u64,
    /// Declarative mapping: canonical field name -> list of candidate XML tag names (first match wins).
    /// Canonical fields: `sku`, `title`, `price`, `sale_price`, `stock`, `currency`, `category`,
    /// `brand`, `barcode`, `image`, `url`, `description`, `availability`.
    pub fields: HashMap<String, Vec<String>>,
}

fn default_pool() -> String {
    "xml_catalog_import".into()
}
fn default_lane() -> String {
    "default_supplier".into()
}
fn default_item_tag() -> String {
    "product".into()
}
fn default_batch_size() -> usize {
    100
}
fn default_one() -> f64 {
    1.0
}
fn default_currency() -> String {
    "USD".into()
}
fn default_hash_ttl() -> u64 {
    604_800
}

impl XmlFeedProfile {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read profile {}: {e}", path.display()))?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "json" => serde_json::from_str(&raw).map_err(|e| format!("invalid JSON profile: {e}")),
            "toml" => toml::from_str(&raw).map_err(|e| format!("invalid TOML profile: {e}")),
            _ => serde_saphyr::from_str(&raw).map_err(|e| format!("invalid YAML profile: {e}")),
        }
    }

    pub fn builtin_generic() -> Self {
        let mut fields = HashMap::new();
        fields.insert(
            "sku".into(),
            vec![
                "sku".into(),
                "id".into(),
                "g:id".into(),
                "stock_code".into(),
            ],
        );
        fields.insert(
            "title".into(),
            vec!["title".into(), "name".into(), "g:title".into()],
        );
        fields.insert("price".into(), vec!["price".into(), "g:price".into()]);
        fields.insert(
            "sale_price".into(),
            vec!["sale_price".into(), "g:sale_price".into()],
        );
        fields.insert(
            "stock".into(),
            vec!["stock".into(), "quantity".into(), "qty".into()],
        );
        fields.insert("currency".into(), vec!["currency".into()]);
        fields.insert(
            "category".into(),
            vec!["category".into(), "g:product_type".into()],
        );
        fields.insert("brand".into(), vec!["brand".into(), "g:brand".into()]);
        fields.insert(
            "barcode".into(),
            vec![
                "barcode".into(),
                "gtin".into(),
                "g:gtin".into(),
                "ean".into(),
            ],
        );
        fields.insert(
            "image".into(),
            vec!["image".into(), "image_url".into(), "g:image_link".into()],
        );
        fields.insert(
            "availability".into(),
            vec!["availability".into(), "g:availability".into()],
        );
        Self {
            feed_id: "generic".into(),
            pool: default_pool(),
            worker_lane: default_lane(),
            item_tag: default_item_tag(),
            batch_size: default_batch_size(),
            price_multiplier: 1.0,
            default_currency: "USD".into(),
            skip_zero_stock: false,
            delta_hash_ttl_secs: default_hash_ttl(),
            fields,
        }
    }
}
