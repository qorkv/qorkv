use crate::bloom::BloomFilter;
use crate::hll::HyperLogLog;
use crate::CoreError;
use hashbrown::{HashMap, HashSet};
use std::collections::VecDeque;

pub const INLINE_MAX_BYTES: usize = 24;
pub const COMPRESS_THRESHOLD_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskPointer {
    pub file_id: u32,
    pub offset: u64,
    pub len: u32,
    pub orig_len: u32,
    pub compressed: bool,
    pub encrypted: bool,
}

#[derive(Debug, Clone)]
pub enum CompactValue {
    /// Zero extra heap allocation for small values (epochs, prices, flags, short tokens).
    Inline {
        buf: [u8; INLINE_MAX_BYTES],
        len: u8,
    },
    /// Compact heap slice without Vec capacity overhead.
    Raw(Box<[u8]>),
    /// LZ4-compressed heap slice with original uncompressed length.
    Compressed { data: Box<[u8]>, orig_len: u32 },
    /// Cold entry spilled to per-tenant warm disk slab (only 24 bytes in RAM).
    WarmDisk(DiskPointer),
    /// Hash map value for HGET/HSET/HGETALL/HINCRBY (EpochManager compatible).
    Hash(HashMap<Box<str>, CompactValue>),
    /// Sorted set (member -> score) for leaderboards, price ranges, delayed jobs.
    ZSet(HashMap<Box<str>, f64>),
    /// Built-in Bloom Filter for low-RAM cache penetration protection.
    Bloom(Box<BloomFilter>),
    /// Doubly-ended queue for LPUSH/RPUSH/LPOP/RPOP/LRANGE/LLEN.
    List(VecDeque<CompactValue>),
    /// Unordered unique set for SADD/SREM/SMEMBERS/SISMEMBER/SCARD.
    Set(HashSet<Box<str>>),
    /// Fixed 16 KiB HyperLogLog cardinality estimator for PFADD/PFCOUNT.
    HyperLogLog(Box<HyperLogLog>),
}

impl CompactValue {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        if bytes.len() <= INLINE_MAX_BYTES {
            let mut buf = [0u8; INLINE_MAX_BYTES];
            buf[..bytes.len()].copy_from_slice(bytes);
            return Self::Inline {
                buf,
                len: bytes.len() as u8,
            };
        }

        if bytes.len() > COMPRESS_THRESHOLD_BYTES {
            let compressed = lz4_flex::compress(bytes);
            if compressed.len() * 10 < bytes.len() * 9 {
                return Self::Compressed {
                    data: compressed.into_boxed_slice(),
                    orig_len: bytes.len() as u32,
                };
            }
        }

        Self::Raw(bytes.to_vec().into_boxed_slice())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::Inline { buf, len } => Ok(buf[..(*len as usize)].to_vec()),
            Self::Raw(slice) => Ok(slice.to_vec()),
            Self::Compressed { data, orig_len } => lz4_flex::decompress(data, *orig_len as usize)
                .map_err(|e| CoreError::Codec(e.to_string())),
            Self::WarmDisk(_) => Err(CoreError::Codec(
                "cannot decode WarmDisk directly without slab read".to_string(),
            )),
            Self::Hash(_)
            | Self::ZSet(_)
            | Self::Bloom(_)
            | Self::List(_)
            | Self::Set(_)
            | Self::HyperLogLog(_) => Err(CoreError::WrongType { expected: "string" }),
        }
    }

    /// Zero-allocation slice access for inline and raw string values.
    /// Returns `Some(&[u8])` without allocating, or `None` if compressed/disk/non-string.
    #[inline]
    pub fn as_raw_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Inline { buf, len } => Some(&buf[..(*len as usize)]),
            Self::Raw(slice) => Some(slice),
            _ => None,
        }
    }

    pub fn ram_bytes(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        match self {
            Self::Inline { .. } | Self::WarmDisk(_) => base,
            Self::Raw(b) => base + b.len(),
            Self::Compressed { data, .. } => base + data.len(),
            Self::Hash(map) => {
                let entries: usize = map.iter().map(|(k, v)| k.len() + v.ram_bytes() + 16).sum();
                base + entries
            }
            Self::ZSet(map) => {
                let entries: usize = map.keys().map(|k| k.len() + 24).sum();
                base + entries
            }
            Self::Bloom(bf) => base + bf.ram_bytes(),
            Self::List(list) => base + list.iter().map(Self::ram_bytes).sum::<usize>(),
            Self::Set(set) => base + set.iter().map(|s| s.len() + 16).sum::<usize>(),
            Self::HyperLogLog(hll) => base + hll.ram_bytes(),
        }
    }

    pub fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }

    pub fn is_compressed(&self) -> bool {
        matches!(self, Self::Compressed { .. })
    }

    pub fn is_warm_disk(&self) -> bool {
        matches!(self, Self::WarmDisk(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_values_use_inline_storage() {
        let v = CompactValue::from_bytes(b"129.90");
        assert!(v.is_inline());
        assert_eq!(v.to_bytes().unwrap(), b"129.90");
    }

    #[test]
    fn medium_values_use_raw_storage() {
        let payload = vec![b'a'; 128];
        let v = CompactValue::from_bytes(&payload);
        assert!(!v.is_inline());
        assert!(!v.is_compressed());
        assert_eq!(v.to_bytes().unwrap(), payload);
    }

    #[test]
    fn compressible_large_values_use_lz4_and_save_ram() {
        let payload = br#"{"id":42,"title":"Sample Telemetry Record","value":1299.90,"unit":"ms","count":50,"desc":"Repeated structured payload segment for LZ4 compression ratio verification repeated text repeated text repeated text repeated text repeated text repeated text"}"#.repeat(4);
        let v = CompactValue::from_bytes(&payload);
        assert!(v.is_compressed());
        assert!(v.ram_bytes() < payload.len() / 2);
        assert_eq!(v.to_bytes().unwrap(), payload);
    }

    #[test]
    fn incompressible_data_falls_back_to_raw() {
        let mut pseudo_random = Vec::with_capacity(512);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..512 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            pseudo_random.push((x & 0xFF) as u8);
        }
        let v = CompactValue::from_bytes(&pseudo_random);
        assert!(!v.is_compressed());
        assert_eq!(v.to_bytes().unwrap(), pseudo_random);
    }
}
