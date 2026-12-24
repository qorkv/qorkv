#![forbid(unsafe_code)]

//! Zero-Restart Dynamic Multi-Tenant SaaS Database Route Registry.
//! Allows SaaS control planes (Laravel, Go, Node.js, etc.) to dynamically register, update,
//! or remove per-database caching, Read-Replica, and CDC rules at runtime via
//! `POST /api/v1/proxy/routes` without restarting QorKV.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicDbRoute {
    /// Target database/schema name (e.g. "shop_101_db"). Matched case-insensitively.
    pub database: String,
    /// Optional subscription tier label (e.g. "starter", "pro", "enterprise").
    #[serde(default)]
    pub plan: Option<String>,
    /// Optional upstream primary override for sharded SaaS databases.
    #[serde(default)]
    pub upstream_addr: Option<String>,
    /// Optional per-database Read-Replica override.
    #[serde(default)]
    pub read_replicas: Option<Vec<String>>,
    /// Optional per-database cache TTL override in seconds.
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    /// Optional per-database cacheable table whitelist override.
    #[serde(default)]
    pub cacheable_tables: Option<Vec<String>>,
    /// Optional per-database excluded table blacklist override.
    #[serde(default)]
    pub exclude_tables: Option<Vec<String>>,
    /// Optional per-database CDC tables override.
    #[serde(default)]
    pub cdc_tables: Option<Vec<String>>,
    /// Optional per-database embedded Kafka-style CDC topic toggle.
    #[serde(default)]
    pub cdc_topic: Option<bool>,
}

#[derive(Default)]
pub struct DynamicRouteRegistry {
    /// `(tenant_name, database_lower) -> DynamicDbRoute`
    routes: RwLock<HashMap<(String, String), DynamicDbRoute>>,
}

impl DynamicRouteRegistry {
    pub fn upsert(
        &self,
        tenant: &str,
        mut route: DynamicDbRoute,
    ) -> Result<DynamicDbRoute, String> {
        let db = route.database.trim().to_ascii_lowercase();
        if db.is_empty() {
            return Err("database name must not be empty".to_string());
        }
        route.database = db.clone();
        if let Ok(mut guard) = self.routes.write() {
            guard.insert((tenant.to_string(), db), route.clone());
        }
        Ok(route)
    }

    pub fn remove(&self, tenant: &str, database: &str) -> bool {
        let db = database.trim().to_ascii_lowercase();
        self.routes
            .write()
            .ok()
            .and_then(|mut g| g.remove(&(tenant.to_string(), db)))
            .is_some()
    }

    pub fn get(&self, tenant: &str, database: &str) -> Option<DynamicDbRoute> {
        let db = database.trim().to_ascii_lowercase();
        self.routes
            .read()
            .ok()
            .and_then(|g| g.get(&(tenant.to_string(), db)).cloned())
    }

    pub fn list(&self, tenant: &str) -> Vec<DynamicDbRoute> {
        let Ok(guard) = self.routes.read() else {
            return Vec::new();
        };
        let mut out: Vec<DynamicDbRoute> = guard
            .iter()
            .filter(|((t, _), _)| t == tenant)
            .map(|(_, r)| r.clone())
            .collect();
        out.sort_by(|a, b| a.database.cmp(&b.database));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_route_registry_supports_live_upsert_lookup_and_delete() {
        let reg = DynamicRouteRegistry::default();
        let r = reg
            .upsert(
                "tenant_a",
                DynamicDbRoute {
                    database: "Shop_101_DB".into(),
                    plan: Some("pro".into()),
                    upstream_addr: Some("10.0.1.25:3306".into()),
                    read_replicas: Some(vec!["10.0.1.26:3306".into()]),
                    cache_ttl_secs: Some(60),
                    cacheable_tables: Some(vec!["products".into(), "categories".into()]),
                    exclude_tables: Some(vec!["sessions".into()]),
                    cdc_tables: Some(vec!["orders".into()]),
                    cdc_topic: Some(true),
                },
            )
            .unwrap();
        assert_eq!(r.database, "shop_101_db");

        let found = reg.get("tenant_a", "SHOP_101_DB").unwrap();
        assert_eq!(found.plan.as_deref(), Some("pro"));
        assert_eq!(reg.list("tenant_a").len(), 1);
        assert!(reg.list("tenant_b").is_empty());

        assert!(reg.remove("tenant_a", "shop_101_db"));
        assert!(reg.get("tenant_a", "shop_101_db").is_none());
    }
}
