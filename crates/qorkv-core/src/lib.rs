#![forbid(unsafe_code)]

pub mod admission;
pub mod agent_memory;
pub mod audit;
pub mod backup;
pub mod bloom;
pub mod cluster;
pub mod disk_slab;
pub mod doc_query;
pub mod engine;
pub mod engine_v2;
pub mod engine_v3;
pub mod functions;
pub mod geo;
pub mod hash_ring;
pub mod hll;
pub mod hnsw;
pub mod inline_key;
pub mod json_path;
pub mod locks;
pub mod metrics;
pub mod path_hash;
pub mod queue;
pub mod ratelimit;
pub mod replication;
pub mod s3fifo;
pub mod search;
pub mod security;
pub mod semantic_cache;
pub mod sieve;
pub mod slowlog;
pub mod snapshot;
pub mod streams;
pub mod timeseries;
pub mod topics;
pub mod ttl_buckets;
pub mod value;
pub mod vector;
pub mod wal;
pub mod work_stealing;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("compression/decompression error: {0}")]
    Codec(String),
    #[error("encryption/decryption error: {0}")]
    Crypto(String),
    #[error("disk slab I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("type mismatch: expected {expected}")]
    WrongType { expected: &'static str },
    #[error("value is not a valid integer")]
    NotInteger,
    #[error("tenant RAM and disk quota exceeded")]
    QuotaExceeded,
    #[error("rate limit exceeded for tenant")]
    RateLimited,
    #[error("READONLY You can't write against a read only replica.")]
    ReadOnly,
    #[error("unauthorized: {0}")]
    Unauthorized(String),
}
