//! Sandboxed, `#![forbid(unsafe_code)]` Atomic Server-Side Functions (Redis Lua Alternative).
//!
//! Eliminates C-Lua memory safety vulnerabilities and unbounded infinite loops while providing
//! deterministic, single-RTT atomic business rules (stock reservation, compare-and-swap,
//! capped increments, and composite conditional mutations).

use crate::CoreError;
use hashbrown::HashMap;
use serde::{Deserialize, Serialize};

const MAX_FUNCTIONS_PER_TENANT: usize = 128;
const MAX_OPS_PER_FUNCTION: usize = 32;

/// Declarative, bounded-step atomic operations executed inside a single tenant transaction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AtomicOp {
    /// Atomically decrements an integer key by `amount` ONLY if `current >= min_remaining`.
    /// Prevents overselling in high-concurrency e-commerce flash sales.
    ReserveStock {
        key_arg: usize,
        amount_arg: usize,
        min_remaining: i64,
    },
    /// Atomically increments an integer key by `delta` ONLY if `current + delta <= max_value`.
    IncrCapped {
        key_arg: usize,
        delta_arg: usize,
        max_value: i64,
    },
    /// Compare-and-swap: sets `key` to `new_val_arg` ONLY if current value equals `expected_arg`.
    CompareAndSwap {
        key_arg: usize,
        expected_arg: usize,
        new_val_arg: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSpec {
    pub name: String,
    pub description: String,
    pub ops: Vec<AtomicOp>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FunctionResult {
    pub committed: bool,
    pub values: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Per-tenant sandboxed registry of bounded atomic server-side functions.
#[derive(Default)]
pub struct FunctionRegistry {
    specs: HashMap<String, FunctionSpec>,
}

impl FunctionRegistry {
    pub fn register(&mut self, spec: FunctionSpec) -> Result<(), CoreError> {
        let name = spec.name.trim().to_string();
        if name.is_empty() || name.len() > 64 {
            return Err(CoreError::Codec(
                "function name must be 1..=64 chars".into(),
            ));
        }
        if spec.ops.is_empty() || spec.ops.len() > MAX_OPS_PER_FUNCTION {
            return Err(CoreError::Codec(format!(
                "function must contain 1..={MAX_OPS_PER_FUNCTION} atomic ops"
            )));
        }
        if !self.specs.contains_key(&name) && self.specs.len() >= MAX_FUNCTIONS_PER_TENANT {
            return Err(CoreError::QuotaExceeded);
        }
        self.specs.insert(name, spec);
        Ok(())
    }

    pub fn delete(&mut self, name: &str) -> bool {
        self.specs.remove(name).is_some()
    }

    pub fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = self.specs.keys().cloned().collect();
        names.sort();
        names
    }

    /// Executes a registered function atomically against a key-value context with full rollback
    /// semantics if any precondition fails.
    pub fn execute<Ctx, G, S>(
        &self,
        name: &str,
        args: &[String],
        ctx: &mut Ctx,
        get_val: G,
        set_val: S,
    ) -> Result<FunctionResult, CoreError>
    where
        G: Fn(&Ctx, &str) -> Option<String>,
        S: Fn(&mut Ctx, &str, String),
    {
        let spec = self
            .specs
            .get(name)
            .ok_or_else(|| CoreError::Codec(format!("function '{name}' not found")))?;

        let mut staged: Vec<(String, String)> = Vec::with_capacity(spec.ops.len());
        let mut results: Vec<String> = Vec::with_capacity(spec.ops.len());

        let resolve_arg = |idx: usize| -> Result<&str, CoreError> {
            args.get(idx)
                .map(|s| s.as_str())
                .ok_or_else(|| CoreError::Codec(format!("missing argument index {idx}")))
        };

        for op in &spec.ops {
            match op {
                AtomicOp::ReserveStock {
                    key_arg,
                    amount_arg,
                    min_remaining,
                } => {
                    let key = resolve_arg(*key_arg)?;
                    let amount: i64 = resolve_arg(*amount_arg)?
                        .parse()
                        .map_err(|_| CoreError::NotInteger)?;
                    if amount <= 0 {
                        return Ok(FunctionResult {
                            committed: false,
                            values: Vec::new(),
                            reason: Some("amount_must_be_positive".into()),
                        });
                    }
                    let current: i64 = get_val(ctx, key)
                        .unwrap_or_else(|| "0".into())
                        .parse()
                        .map_err(|_| CoreError::NotInteger)?;
                    let next = current.saturating_sub(amount);
                    if next < *min_remaining {
                        return Ok(FunctionResult {
                            committed: false,
                            values: vec![current.to_string()],
                            reason: Some("insufficient_stock".into()),
                        });
                    }
                    staged.push((key.to_string(), next.to_string()));
                    results.push(next.to_string());
                }
                AtomicOp::IncrCapped {
                    key_arg,
                    delta_arg,
                    max_value,
                } => {
                    let key = resolve_arg(*key_arg)?;
                    let delta: i64 = resolve_arg(*delta_arg)?
                        .parse()
                        .map_err(|_| CoreError::NotInteger)?;
                    let current: i64 = get_val(ctx, key)
                        .unwrap_or_else(|| "0".into())
                        .parse()
                        .map_err(|_| CoreError::NotInteger)?;
                    let next = current.saturating_add(delta);
                    if next > *max_value {
                        return Ok(FunctionResult {
                            committed: false,
                            values: vec![current.to_string()],
                            reason: Some("cap_exceeded".into()),
                        });
                    }
                    staged.push((key.to_string(), next.to_string()));
                    results.push(next.to_string());
                }
                AtomicOp::CompareAndSwap {
                    key_arg,
                    expected_arg,
                    new_val_arg,
                } => {
                    let key = resolve_arg(*key_arg)?;
                    let expected = resolve_arg(*expected_arg)?;
                    let new_val = resolve_arg(*new_val_arg)?;
                    let current = get_val(ctx, key).unwrap_or_default();
                    if current != expected {
                        return Ok(FunctionResult {
                            committed: false,
                            values: vec![current],
                            reason: Some("cas_mismatch".into()),
                        });
                    }
                    staged.push((key.to_string(), new_val.to_string()));
                    results.push(new_val.to_string());
                }
            }
        }

        // All preconditions passed: commit all staged writes atomically.
        for (k, v) in staged {
            set_val(ctx, &k, v);
        }

        Ok(FunctionResult {
            committed: true,
            values: results,
            reason: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_flash_sale_stock_and_coupon_rollback() {
        let mut reg = FunctionRegistry::default();
        reg.register(FunctionSpec {
            name: "checkout_reserve".into(),
            description: "Atomically reserve SKU stock and increment coupon usage".into(),
            ops: vec![
                AtomicOp::ReserveStock {
                    key_arg: 0,
                    amount_arg: 1,
                    min_remaining: 0,
                },
                AtomicOp::IncrCapped {
                    key_arg: 2,
                    delta_arg: 3,
                    max_value: 2,
                },
            ],
        })
        .unwrap();

        let mut kv: HashMap<String, String> = HashMap::new();
        kv.insert("stock:sku1".into(), "5".into());
        kv.insert("coupon:VIP".into(), "1".into());

        // 1st call succeeds: stock 5 -> 3, coupon 1 -> 2
        let r1 = reg
            .execute(
                "checkout_reserve",
                &[
                    "stock:sku1".into(),
                    "2".into(),
                    "coupon:VIP".into(),
                    "1".into(),
                ],
                &mut kv,
                |map, k| map.get(k).cloned(),
                |map, k, v| {
                    map.insert(k.to_string(), v);
                },
            )
            .unwrap();
        assert!(r1.committed);
        assert_eq!(kv.get("stock:sku1").unwrap(), "3");
        assert_eq!(kv.get("coupon:VIP").unwrap(), "2");

        // 2nd call fails coupon cap (2 + 1 > 2) and MUST NOT decrement stock (stays 3)
        let r2 = reg
            .execute(
                "checkout_reserve",
                &[
                    "stock:sku1".into(),
                    "1".into(),
                    "coupon:VIP".into(),
                    "1".into(),
                ],
                &mut kv,
                |map, k| map.get(k).cloned(),
                |map, k, v| {
                    map.insert(k.to_string(), v);
                },
            )
            .unwrap();
        assert!(!r2.committed);
        assert_eq!(r2.reason.as_deref(), Some("cap_exceeded"));
        assert_eq!(kv.get("stock:sku1").unwrap(), "3");
    }
}
