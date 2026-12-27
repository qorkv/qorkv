#![forbid(unsafe_code)]

pub mod binary;
pub mod resp;

use thiserror::Error;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("frame exceeds max allowed size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("malformed protocol frame: {0}")]
    Malformed(String),
    #[error("unknown or unsupported command: {0}")]
    UnknownCommand(String),
    #[error("wrong number of arguments for '{0}'")]
    WrongArity(String),
    #[error("messagepack codec error: {0}")]
    MsgPack(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Ping(Option<String>),
    Hello {
        proto_ver: u8,
    },
    Auth {
        tenant: Option<String>,
        token: String,
    },
    Get {
        key: String,
    },
    Set {
        key: String,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
        nx: bool,
    },
    Del {
        keys: Vec<String>,
    },
    Exists {
        key: String,
    },
    Expire {
        key: String,
        ttl_ms: u64,
    },
    Ttl {
        key: String,
    },
    Incr {
        key: String,
        by: i64,
    },
    MGet {
        keys: Vec<String>,
    },
    HGet {
        key: String,
        field: String,
    },
    HSet {
        key: String,
        field: String,
        value: Vec<u8>,
    },
    HGetAll {
        key: String,
    },
    HIncrBy {
        key: String,
        field: String,
        by: i64,
    },
    ZAdd {
        key: String,
        score: f64,
        member: String,
    },
    ZRange {
        key: String,
        start: isize,
        stop: isize,
    },
    ZScore {
        key: String,
        member: String,
    },
    ZRem {
        key: String,
        member: String,
    },
    BfAdd {
        key: String,
        item: Vec<u8>,
    },
    BfExists {
        key: String,
        item: Vec<u8>,
    },
    QorEpochBump {
        scope: String,
    },
    QorIdempotent {
        key: String,
        value: Vec<u8>,
        ttl_ms: u64,
    },
    QorCompact,
    QorRekey {
        new_key_hex: String,
    },
    QorSweep,
    QorSave,
    QorReplPull {
        offset: u64,
        limit: usize,
        compress_lz4: bool,
    },
    QorReplInfo,
    QorDocPut {
        collection: String,
        id: String,
        json: Vec<u8>,
    },
    QorDocDel {
        collection: String,
        id: String,
    },
    QorIndexCreate {
        collection: String,
        field: String,
    },
    QorQuery {
        sql: String,
    },
    QorRateLimit {
        key: String,
        limit: u64,
        window_ms: u64,
    },
    VecSet {
        index: String,
        id: String,
        vector: String,
        meta: Option<Vec<u8>>,
    },
    VecDel {
        index: String,
        id: String,
    },
    VecSearch {
        index: String,
        vector: String,
        top_k: usize,
    },
    VecInfo {
        index: String,
    },
    QorQueuePush {
        queue: String,
        payload: Vec<u8>,
        delay_ms: u64,
        max_retries: u32,
    },
    QorQueueWpush {
        pool: String,
        worker_lane: String,
        payload: Vec<u8>,
    },
    QorQueueSteal {
        pool: String,
        worker_lane: String,
        visibility_timeout_ms: u64,
    },
    QorQueueWack {
        pool: String,
        job_id: u64,
    },
    QorQueueWstats {
        pool: String,
    },
    QorQueuePop {
        queue: String,
        visibility_timeout_ms: u64,
    },
    QorQueueAck {
        queue: String,
        job_id: u64,
    },
    QorQueueNack {
        queue: String,
        job_id: u64,
    },
    QorQueueInfo {
        queue: String,
    },
    QorFtAdd {
        index: String,
        id: String,
        json: Vec<u8>,
    },
    QorFtDel {
        index: String,
        id: String,
    },
    QorFtSearch {
        index: String,
        query: String,
        options: Vec<String>,
    },
    QorFtHybrid {
        index: String,
        query: String,
        vec_index: String,
        vector: String,
        options: Vec<String>,
    },
    QorFtSuggest {
        index: String,
        prefix: String,
        limit: usize,
    },
    QorFtInfo {
        index: String,
    },
    XAdd {
        stream: String,
        id: String,
        fields: Vec<(String, Vec<u8>)>,
        maxlen: Option<usize>,
        idempotency_key: Option<String>,
        idempotency_ttl_secs: Option<u64>,
    },
    XLen {
        stream: String,
    },
    XTrim {
        stream: String,
        maxlen: Option<usize>,
        minid: Option<String>,
    },
    XDel {
        stream: String,
        ids: Vec<String>,
    },
    XRange {
        stream: String,
        start: String,
        end: String,
        count: Option<usize>,
    },
    XRead {
        streams: Vec<(String, String)>,
        count: Option<usize>,
    },
    XGroupCreate {
        stream: String,
        group: String,
        start_id: String,
    },
    XReadGroup {
        group: String,
        consumer: String,
        streams: Vec<(String, String)>,
        count: Option<usize>,
    },
    XAck {
        stream: String,
        group: String,
        ids: Vec<String>,
    },
    XPending {
        stream: String,
        group: String,
        start: Option<String>,
        end: Option<String>,
        count: Option<usize>,
        consumer: Option<String>,
    },
    XAutoClaim {
        stream: String,
        group: String,
        consumer: String,
        min_idle_ms: u64,
        start: String,
        count: Option<usize>,
        just_id: bool,
        max_delivery: Option<u64>,
        dlq_stream: Option<String>,
        backoff_base_ms: Option<u64>,
    },
    XClaim {
        stream: String,
        group: String,
        consumer: String,
        min_idle_ms: u64,
        ids: Vec<String>,
        force: bool,
        just_id: bool,
        retry_count: Option<u64>,
    },
    ClientTracking {
        enabled: bool,
        prefix: Option<String>,
    },
    TsAdd {
        key: String,
        ts_ms: Option<u64>,
        value: f64,
        retention_ms: Option<u64>,
    },
    TsGet {
        key: String,
    },
    TsRange {
        key: String,
        from_ms: u64,
        to_ms: u64,
        agg: Option<(String, u64)>,
    },
    TsInfo {
        key: String,
    },
    ClusterKeySlot {
        key: String,
    },
    ClusterInfo,
    ClusterSlots,
    QorClusterAddSlots {
        node_id: String,
        addr: String,
        start: u16,
        end: u16,
    },
    QorClusterRoute {
        key: String,
    },
    QorHaStatus,
    QorHaElect {
        votes: usize,
        total_nodes: usize,
    },
    QorBackupCreate {
        label: String,
    },
    QorBackupList,
    QorBackupVerify {
        label: String,
    },
    QorHnswAdd {
        index: String,
        id: String,
        vector: Vec<f32>,
    },
    QorHnswSearch {
        index: String,
        query: Vec<f32>,
        k: usize,
        ef: Option<usize>,
    },
    QorHnswDel {
        index: String,
        id: String,
    },
    QorHnswInfo {
        index: String,
    },
    QorFnRegister {
        spec_json: Vec<u8>,
    },
    QorFnCall {
        name: String,
        args: Vec<String>,
    },
    QorFnList,
    QorFnDel {
        name: String,
    },
    QorSemanticSet {
        id: String,
        vector: Vec<f32>,
        response: String,
        ttl_ms: Option<u64>,
    },
    QorSemanticGet {
        query: Vec<f32>,
        threshold: f32,
    },
    GeoAdd {
        key: String,
        lon: f64,
        lat: f64,
        member: String,
    },
    GeoDist {
        key: String,
        m1: String,
        m2: String,
    },
    GeoSearch {
        key: String,
        lon: f64,
        lat: f64,
        radius_km: f64,
        limit: usize,
    },
    JsonSet {
        key: String,
        path: String,
        value_json: Vec<u8>,
    },
    JsonGet {
        key: String,
        path: String,
    },
    JsonNumIncrBy {
        key: String,
        path: String,
        delta: f64,
    },
    QorTopicCreate {
        topic: String,
        partitions: u32,
        retention_max: usize,
    },
    QorTopicProduce {
        topic: String,
        key: Option<String>,
        payload: Vec<u8>,
    },
    QorTopicConsume {
        topic: String,
        group: String,
        partition: u32,
        count: usize,
    },
    QorTopicSeek {
        topic: String,
        group: String,
        partition: u32,
        offset: u64,
    },
    QorTopicDlq {
        topic: String,
        group: String,
        partition: u32,
        offset: u64,
        reason: String,
    },
    QorTopicInfo {
        topic: String,
    },
    QorAuditVerify,
    QorMetrics,
    QorHotKeys {
        top_n: usize,
    },
    HExpire {
        key: String,
        ttl_secs: u64,
        fields: Vec<String>,
    },
    HTtl {
        key: String,
        fields: Vec<String>,
    },
    HSetEx {
        key: String,
        ttl_secs: u64,
        pairs: Vec<(String, Vec<u8>)>,
    },
    HGetEx {
        key: String,
        ttl_secs: Option<u64>,
        persist: bool,
        fields: Vec<String>,
    },
    HGetDel {
        key: String,
        fields: Vec<String>,
    },
    MemoryUsage {
        key: String,
    },
    SlowLogGet {
        count: usize,
    },
    SlowLogLen,
    SlowLogReset,
    QorLockAcquire {
        resource: String,
        owner: String,
        ttl_ms: u64,
    },
    QorLockRenew {
        resource: String,
        owner: String,
        ttl_ms: u64,
    },
    QorLockRelease {
        resource: String,
        owner: String,
    },
    QorLockInfo {
        resource: String,
    },
    QorMemAdd {
        agent_id: String,
        kind: String,
        content: String,
        tags: Vec<String>,
        vec_json: Option<String>,
        ttl_secs: Option<u64>,
    },
    QorMemRecall {
        agent_id: String,
        query: String,
        limit: usize,
        kind_filter: Option<String>,
        tag_filter: Option<String>,
    },
    QorMemSupersede {
        agent_id: String,
        old_id: String,
        new_content: String,
        vec_json: Option<String>,
    },
    QorMemTimeline {
        agent_id: String,
        limit: usize,
        include_superseded: bool,
    },
    QorMemForget {
        agent_id: String,
        mem_id: String,
    },
    QorPathSet {
        ns: String,
        path: String,
        value: Vec<u8>,
    },
    QorPathMatch {
        ns: String,
        query_path: String,
    },
    QorPathPrefix {
        ns: String,
        prefix: String,
        limit: usize,
    },
    QorPathDel {
        ns: String,
        path: String,
    },
    LPush {
        key: String,
        values: Vec<Vec<u8>>,
    },
    RPush {
        key: String,
        values: Vec<Vec<u8>>,
    },
    LPop {
        key: String,
    },
    RPop {
        key: String,
    },
    LRange {
        key: String,
        start: isize,
        stop: isize,
    },
    LLen {
        key: String,
    },
    SAdd {
        key: String,
        members: Vec<String>,
    },
    SRem {
        key: String,
        members: Vec<String>,
    },
    SMembers {
        key: String,
    },
    SIsMember {
        key: String,
        member: String,
    },
    SCard {
        key: String,
    },
    PfAdd {
        key: String,
        items: Vec<Vec<u8>>,
    },
    PfCount {
        key: String,
    },
    Scan {
        cursor: usize,
        pattern: Option<String>,
        count: usize,
    },
    Publish {
        channel: String,
        payload: Vec<u8>,
    },
    Subscribe {
        channels: Vec<String>,
    },
    Unsubscribe {
        channels: Vec<String>,
    },
    Multi,
    Exec,
    Discard,
    FlushDb,
    Info,
    QorRingAdd {
        ring: String,
        node: String,
        weight: u32,
        vnodes: u32,
        zone: Option<String>,
    },
    QorRingRemove {
        ring: String,
        node: String,
    },
    QorRingRoute {
        ring: String,
        key: String,
        replicas: usize,
        use_hrw: bool,
        rack_aware: bool,
    },
    QorRingNodes {
        ring: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Vec<u8>),
    Nil,
    Array(Vec<Reply>),
}
