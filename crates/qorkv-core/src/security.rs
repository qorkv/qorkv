use crate::CoreError;
use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TenantId(pub u32);

/// Configurable security & performance profile for QorKV.
///
/// Users can choose the exact trade-off between strict multi-tenant Zero-Trust isolation
/// and raw single-tenant loopback throughput:
/// - `ZeroTrust` (default): mandatory `AUTH`, RBAC + key-prefix ACL, brute-force IP lockout,
///   per-tenant QPS rate limiting, strict RAM/Disk quotas, and hash-chained Audit Log.
/// - `Acl`: lightweight Redis/Valkey-compatible mode (`AUTH` + command/prefix ACL), bypassing
///   hot-path rate-limit mutexes and audit-log hashing.
/// - `FastSingle`: maximum-speed single-tenant trusted mode (loopback/private VPC) —
///   auto-binds connections to the default tenant without requiring `AUTH` and bypasses
///   hot-path RBAC, rate-limit, and audit checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    #[default]
    ZeroTrust,
    Acl,
    FastSingle,
}

impl SecurityMode {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::ZeroTrust => 0,
            Self::Acl => 1,
            Self::FastSingle => 2,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Acl,
            2 => Self::FastSingle,
            _ => Self::ZeroTrust,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroTrust => "zero_trust",
            Self::Acl => "acl",
            Self::FastSingle => "fast_single",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    ReadOnly,
    App,
    Ops,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Read,
    Write,
    Ops,
    Admin,
}

#[derive(Clone, Deserialize)]
pub struct UserConfig {
    pub username: String,
    pub token: String,
    pub role: Role,
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
}

impl std::fmt::Debug for UserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserConfig")
            .field("username", &self.username)
            .field("token", &"[REDACTED]")
            .field("role", &self.role)
            .field("allowed_prefixes", &self.allowed_prefixes)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    pub tenant: TenantId,
    pub username: String,
    pub role: Role,
    pub allowed_prefixes: Vec<String>,
}

impl AuthPrincipal {
    pub fn can_run(&self, perm: Permission) -> bool {
        match self.role {
            Role::Admin => true,
            Role::App => matches!(perm, Permission::Read | Permission::Write),
            Role::Ops => matches!(perm, Permission::Read | Permission::Ops),
            Role::ReadOnly => matches!(perm, Permission::Read),
        }
    }

    pub fn can_access_key(&self, key: &str) -> bool {
        if self.allowed_prefixes.is_empty() || self.role == Role::Admin {
            return true;
        }
        self.allowed_prefixes.iter().any(|p| key.starts_with(p))
    }
}

#[derive(Clone, Deserialize)]
pub struct TenantConfig {
    pub id: u32,
    pub name: String,
    pub token: String,
    pub ram_limit_bytes: usize,
    #[serde(default = "default_disk_limit")]
    pub disk_limit_bytes: usize,
    #[serde(default = "default_max_qps")]
    pub max_qps: u32,
    #[serde(default)]
    pub encrypt_at_rest: bool,
    #[serde(default)]
    pub encryption_key_hex: Option<String>,
    #[serde(default)]
    pub users: Vec<UserConfig>,
}

impl std::fmt::Debug for TenantConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("token", &"[REDACTED]")
            .field("ram_limit_bytes", &self.ram_limit_bytes)
            .field("disk_limit_bytes", &self.disk_limit_bytes)
            .field("max_qps", &self.max_qps)
            .field("encrypt_at_rest", &self.encrypt_at_rest)
            .field(
                "encryption_key_hex",
                &self.encryption_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("users", &self.users)
            .finish()
    }
}

fn default_disk_limit() -> usize {
    512 * 1024 * 1024
}

fn default_max_qps() -> u32 {
    50_000
}

impl TenantConfig {
    pub fn parsed_encryption_key(&self) -> Result<Option<[u8; 32]>, CoreError> {
        if !self.encrypt_at_rest {
            return Ok(None);
        }
        let hex_str = self.encryption_key_hex.as_deref().unwrap_or("");
        if hex_str.len() != 64 {
            return Err(CoreError::Crypto(
                "encryption_key_hex must be 64 hex chars (32 bytes)".to_string(),
            ));
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
        }
        Ok(Some(out))
    }
}

struct TokenBucket {
    tokens: f64,
    max_tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(max_qps: u32) -> Self {
        let cap = (max_qps.max(1)) as f64;
        Self {
            tokens: cap,
            max_tokens: cap,
            last_refill: Instant::now(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.max_tokens).min(self.max_tokens);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct StoredAccount {
    tenant_name: String,
    token_bytes: Vec<u8>,
    principal: AuthPrincipal,
}

pub struct AuthRegistry {
    accounts: Vec<StoredAccount>,
    tenants_by_id: HashMap<TenantId, TenantConfig>,
    limiters: HashMap<TenantId, Mutex<TokenBucket>>,
    default_tenant: Option<TenantId>,
    rate_limit_enabled: AtomicBool,
}

impl AuthRegistry {
    pub fn new(configs: Vec<TenantConfig>) -> Self {
        let mut accounts = Vec::new();
        let mut tenants_by_id = HashMap::new();
        let mut limiters = HashMap::new();
        let default_tenant = configs.first().map(|c| TenantId(c.id));

        for cfg in configs {
            let tid = TenantId(cfg.id);
            let tname = cfg.name.to_lowercase();

            // Tenant master admin account (backward-compatible)
            accounts.push(StoredAccount {
                tenant_name: tname.clone(),
                token_bytes: cfg.token.as_bytes().to_vec(),
                principal: AuthPrincipal {
                    tenant: tid,
                    username: "admin".to_string(),
                    role: Role::Admin,
                    allowed_prefixes: Vec::new(),
                },
            });

            // Per-tenant RBAC sub-users
            for u in &cfg.users {
                accounts.push(StoredAccount {
                    tenant_name: tname.clone(),
                    token_bytes: u.token.as_bytes().to_vec(),
                    principal: AuthPrincipal {
                        tenant: tid,
                        username: u.username.to_lowercase(),
                        role: u.role,
                        allowed_prefixes: u.allowed_prefixes.clone(),
                    },
                });
            }

            limiters.insert(tid, Mutex::new(TokenBucket::new(cfg.max_qps)));
            tenants_by_id.insert(tid, cfg);
        }

        Self {
            accounts,
            tenants_by_id,
            limiters,
            default_tenant,
            rate_limit_enabled: AtomicBool::new(true),
        }
    }

    pub fn set_rate_limit_enabled(&self, enabled: bool) {
        self.rate_limit_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn default_tenant(&self) -> Option<TenantId> {
        self.default_tenant
    }

    /// Constant-time credential verification supporting:
    /// - `AUTH <tenant>:<username> <token>` (RBAC account)
    /// - `AUTH <tenant> <token>` (matches tenant master or sub-user within that tenant)
    /// - `AUTH <token>` (single-token lookup)
    pub fn authenticate_principal(
        &self,
        identity: Option<&str>,
        token: &str,
    ) -> Result<AuthPrincipal, CoreError> {
        let given = token.as_bytes();
        let (target_tenant, target_user) = match identity.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => match id.split_once(':') {
                Some((t, u)) => (Some(t.to_lowercase()), Some(u.to_lowercase())),
                None => (Some(id.to_lowercase()), None),
            },
            None => (None, None),
        };

        let mut matched: Option<AuthPrincipal> = None;
        for acc in &self.accounts {
            if let Some(ref tt) = target_tenant {
                if &acc.tenant_name != tt {
                    continue;
                }
            }
            if let Some(ref tu) = target_user {
                if &acc.principal.username != tu {
                    continue;
                }
            }
            if constant_time_bytes_eq(&acc.token_bytes, given) {
                matched = Some(acc.principal.clone());
            }
        }

        matched.ok_or_else(|| CoreError::Unauthorized("invalid credentials".to_string()))
    }

    /// Backward-compatible wrapper returning only `TenantId`.
    pub fn authenticate(
        &self,
        tenant_name: Option<&str>,
        token: &str,
    ) -> Result<TenantId, CoreError> {
        self.authenticate_principal(tenant_name, token)
            .map(|p| p.tenant)
    }

    #[inline]
    pub fn check_rate_limit(&self, tenant: TenantId) -> Result<(), CoreError> {
        if !self.rate_limit_enabled.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Some(m) = self.limiters.get(&tenant) {
            let mut bucket = m.lock().map_err(|_| CoreError::RateLimited)?;
            if !bucket.allow() {
                return Err(CoreError::RateLimited);
            }
        }
        Ok(())
    }

    pub fn config(&self, tenant: TenantId) -> Option<&TenantConfig> {
        self.tenants_by_id.get(&tenant)
    }

    pub fn all_configs(&self) -> impl Iterator<Item = &TenantConfig> {
        self.tenants_by_id.values()
    }
}

fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}
