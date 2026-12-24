use crate::CoreError;
use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum per-tenant RAM budget for time-series samples (32 MiB).
const MAX_TS_BYTES_PER_TENANT: usize = 32 * 1024 * 1024;
/// Default retention window (7 days in ms) when unspecified.
const DEFAULT_RETENTION_MS: u64 = 7 * 24 * 3600 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TsSample {
    pub ts_ms: u64,
    pub value: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsAgg {
    Avg,
    Sum,
    Min,
    Max,
    Count,
}

impl TsAgg {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.to_ascii_lowercase().as_str() {
            "avg" => Ok(Self::Avg),
            "sum" => Ok(Self::Sum),
            "min" => Ok(Self::Min),
            "max" => Ok(Self::Max),
            "count" => Ok(Self::Count),
            _ => Err(CoreError::Codec(format!(
                "unsupported TS aggregation: {raw}"
            ))),
        }
    }
}

#[derive(Debug)]
struct Series {
    samples: VecDeque<TsSample>,
    retention_ms: u64,
}

impl Default for Series {
    fn default() -> Self {
        Self {
            samples: VecDeque::new(),
            retention_ms: DEFAULT_RETENTION_MS,
        }
    }
}

/// Per-tenant Time-Series engine for live e-commerce metrics (orders/min, revenue, views, latency).
#[derive(Debug, Default)]
pub struct TimeSeriesStore {
    series: HashMap<String, Series>,
    used_bytes: usize,
}

impl TimeSeriesStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        key: &str,
        ts_ms: Option<u64>,
        value: f64,
        retention_ms: Option<u64>,
    ) -> Result<u64, CoreError> {
        if !value.is_finite() {
            return Err(CoreError::Codec("TS.ADD value must be finite".into()));
        }
        let sample_bytes = std::mem::size_of::<TsSample>() + 8;
        if self.used_bytes.saturating_add(sample_bytes) > MAX_TS_BYTES_PER_TENANT {
            return Err(CoreError::QuotaExceeded);
        }

        let ts = ts_ms.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        });

        let s = self.series.entry(key.to_string()).or_default();
        if let Some(ret) = retention_ms {
            s.retention_ms = ret;
        }

        // Update last sample if same timestamp, or append in monotonic order
        if let Some(last) = s.samples.back_mut() {
            if last.ts_ms == ts {
                last.value = value;
            } else if ts > last.ts_ms {
                s.samples.push_back(TsSample { ts_ms: ts, value });
                self.used_bytes = self.used_bytes.saturating_add(sample_bytes);
            } else {
                // Out-of-order insert via binary search
                let pos = s.samples.partition_point(|x| x.ts_ms < ts);
                if pos < s.samples.len() && s.samples[pos].ts_ms == ts {
                    s.samples[pos].value = value;
                } else {
                    s.samples.insert(pos, TsSample { ts_ms: ts, value });
                    self.used_bytes = self.used_bytes.saturating_add(sample_bytes);
                }
            }
        } else {
            s.samples.push_back(TsSample { ts_ms: ts, value });
            self.used_bytes = self.used_bytes.saturating_add(sample_bytes);
        }

        // Enforce retention window
        if s.retention_ms > 0 {
            let cutoff = ts.saturating_sub(s.retention_ms);
            while let Some(front) = s.samples.front() {
                if front.ts_ms < cutoff {
                    s.samples.pop_front();
                    self.used_bytes = self.used_bytes.saturating_sub(sample_bytes);
                } else {
                    break;
                }
            }
        }

        Ok(ts)
    }

    pub fn get_latest(&self, key: &str) -> Option<TsSample> {
        self.series.get(key).and_then(|s| s.samples.back().copied())
    }

    pub fn range(
        &self,
        key: &str,
        from_ms: u64,
        to_ms: u64,
        agg: Option<(TsAgg, u64)>,
    ) -> Vec<TsSample> {
        let Some(s) = self.series.get(key) else {
            return Vec::new();
        };
        let iter = s
            .samples
            .iter()
            .filter(|p| p.ts_ms >= from_ms && p.ts_ms <= to_ms);

        let Some((agg_fn, bucket_ms)) = agg else {
            return iter.take(5000).copied().collect();
        };

        let step = bucket_ms.max(1);
        let mut buckets: Vec<(u64, f64, f64, f64, usize)> = Vec::new(); // (bucket_ts, sum, min, max, count)

        for p in iter {
            let b_ts = (p.ts_ms / step) * step;
            if let Some(last) = buckets.last_mut() {
                if last.0 == b_ts {
                    last.1 += p.value;
                    if p.value < last.2 {
                        last.2 = p.value;
                    }
                    if p.value > last.3 {
                        last.3 = p.value;
                    }
                    last.4 += 1;
                    continue;
                }
            }
            buckets.push((b_ts, p.value, p.value, p.value, 1));
            if buckets.len() >= 5000 {
                break;
            }
        }

        buckets
            .into_iter()
            .map(|(b_ts, sum, min_v, max_v, cnt)| {
                let v = match agg_fn {
                    TsAgg::Avg => sum / (cnt as f64),
                    TsAgg::Sum => sum,
                    TsAgg::Min => min_v,
                    TsAgg::Max => max_v,
                    TsAgg::Count => cnt as f64,
                };
                TsSample {
                    ts_ms: b_ts,
                    value: (v * 10_000.0).round() / 10_000.0,
                }
            })
            .collect()
    }

    pub fn info(&self, key: &str) -> (usize, u64) {
        self.series
            .get(key)
            .map(|s| (s.samples.len(), s.retention_ms))
            .unwrap_or((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeseries_add_retention_and_downsampled_aggregation_work() {
        let mut ts = TimeSeriesStore::new();
        ts.add("sales:revenue", Some(1000), 120.0, Some(60_000))
            .unwrap();
        ts.add("sales:revenue", Some(1500), 180.0, Some(60_000))
            .unwrap();
        ts.add("sales:revenue", Some(2200), 300.0, Some(60_000))
            .unwrap();

        assert_eq!(ts.get_latest("sales:revenue").unwrap().value, 300.0);
        let raw = ts.range("sales:revenue", 0, 5000, None);
        assert_eq!(raw.len(), 3);

        // 1000ms bucket SUM: bucket 1000 => 300.0, bucket 2000 => 300.0
        let agg = ts.range("sales:revenue", 0, 5000, Some((TsAgg::Sum, 1000)));
        assert_eq!(agg.len(), 2);
        assert_eq!(agg[0].ts_ms, 1000);
        assert_eq!(agg[0].value, 300.0);
        assert_eq!(agg[1].ts_ms, 2000);
        assert_eq!(agg[1].value, 300.0);
    }
}
