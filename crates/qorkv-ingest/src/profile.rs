#![forbid(unsafe_code)]

//! Declarative YAML / JSON / TOML catalog ingestion profiles for any e-commerce platform
//! (Shopify CSV, WooCommerce XML, Google Merchant RSS, Meta Catalog, Magento/OpenCart, B2B/ERP JSONL).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FeedFormat {
    #[default]
    Xml,
    Csv,
    Jsonl,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingRule {
    #[serde(default)]
    pub min_price: f64,
    #[serde(default)]
    pub max_price: Option<f64>,
    #[serde(default = "default_one")]
    pub multiplier: f64,
    #[serde(default)]
    pub fixed_markup: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnomalyGuard {
    /// Reject/quarantine products whose final price is below this threshold (e.g. `1.0`).
    #[serde(default)]
    pub min_allowed_price: f64,
    /// Quarantine products whose price dropped more than this % vs previous QorKV snapshot (e.g. `50.0`).
    #[serde(default)]
    pub max_price_drop_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XmlFeedProfile {
    /// Logical feed identifier used for delta-hash namespace (`feed:<feed_id>:h:<sku>`).
    pub feed_id: String,
    /// Input feed format: `xml` (default), `csv`, or `jsonl`.
    #[serde(default)]
    pub format: FeedFormat,
    /// CSV delimiter character (default `,`; set `;` for European ERP CSVs).
    #[serde(default = "default_csv_delim")]
    pub csv_delimiter: char,
    /// Work-Stealing queue pool name (`QOR.QUEUE.WPUSH <pool> <worker_lane> <batch_json>`).
    #[serde(default = "default_pool")]
    pub pool: String,
    /// Worker lane name (e.g. `supplier_alpha`, `shopify_main`). Idle workers steal from busy lanes.
    #[serde(default = "default_lane")]
    pub worker_lane: String,
    /// Repeating XML element name representing a single product (e.g. `item`, `product`, `entry`).
    #[serde(default = "default_item_tag")]
    pub item_tag: String,
    /// Number of changed canonical products packed into one Work-Stealing queue batch.
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Base multiplier applied when no `pricing_rules` tier matches.
    #[serde(default = "default_one")]
    pub price_multiplier: f64,
    /// Optional tiered pricing rules (first matching range wins).
    #[serde(default)]
    pub pricing_rules: Vec<PricingRule>,
    /// Optional VAT percentage to add on top of computed price (e.g. `20.0` for +20% VAT).
    #[serde(default)]
    pub vat_rate_pct: f64,
    /// Optional psychological price rounding ending (e.g. `0.90` or `0.99`: `142.34 -> 142.90`).
    #[serde(default)]
    pub round_ending: Option<f64>,
    /// Optional default currency code if not present in the feed item (e.g. `USD`, `EUR`, `TRY`).
    #[serde(default = "default_currency")]
    pub default_currency: String,
    /// Skip items whose parsed stock quantity is `<= 0`.
    #[serde(default)]
    pub skip_zero_stock: bool,
    /// Detect SKUs present in the previous run but absent in this run, emitting `out_of_stock` tombstones.
    #[serde(default)]
    pub detect_missing_skus: bool,
    /// Price anomaly guard that routes suspicious price drops to `<pool>:quarantine`.
    #[serde(default)]
    pub anomaly_guard: AnomalyGuard,
    /// Optional QorKV BM25/Facet search index name to auto-sync changed products (`QOR.FT.ADD`).
    #[serde(default)]
    pub sync_search_index: Option<String>,
    /// Delta-hash TTL in seconds inside QorKV (default 7 days = 604800s).
    #[serde(default = "default_hash_ttl")]
    pub delta_hash_ttl_secs: u64,
    /// Declarative mapping: canonical field name -> list of candidate XML tags / CSV headers / JSON keys.
    pub fields: HashMap<String, Vec<String>>,
}

fn default_csv_delim() -> char {
    ','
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

    /// Computes final retail price using tiered `pricing_rules` (or `price_multiplier`),
    /// optional `vat_rate_pct`, and optional psychological `round_ending` (e.g. `.90` / `.99`).
    pub fn apply_pricing(&self, base_price: f64) -> f64 {
        if base_price <= 0.0 {
            return 0.0;
        }
        let mut p =
            if let Some(rule) = self.pricing_rules.iter().find(|r| {
                base_price >= r.min_price && r.max_price.is_none_or(|mx| base_price <= mx)
            }) {
                base_price * rule.multiplier + rule.fixed_markup
            } else {
                base_price * self.price_multiplier
            };
        if self.vat_rate_pct > 0.0 {
            p *= 1.0 + (self.vat_rate_pct / 100.0);
        }
        if let Some(ending) = self.round_ending {
            if (0.0..1.0).contains(&ending) {
                p = p.floor() + ending;
            }
        }
        (p * 100.0).round() / 100.0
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
            vec![
                "image".into(),
                "image_url".into(),
                "g:image_link".into(),
                "g:additional_image_link".into(),
            ],
        );
        fields.insert(
            "availability".into(),
            vec!["availability".into(), "g:availability".into()],
        );
        Self {
            feed_id: "generic".into(),
            format: FeedFormat::Xml,
            csv_delimiter: ',',
            pool: default_pool(),
            worker_lane: default_lane(),
            item_tag: default_item_tag(),
            batch_size: default_batch_size(),
            price_multiplier: 1.0,
            pricing_rules: Vec::new(),
            vat_rate_pct: 0.0,
            round_ending: None,
            default_currency: "USD".into(),
            skip_zero_stock: false,
            detect_missing_skus: false,
            anomaly_guard: AnomalyGuard::default(),
            sync_search_index: None,
            delta_hash_ttl_secs: default_hash_ttl(),
            fields,
        }
    }
}
