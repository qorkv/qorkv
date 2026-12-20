# Security Policy

## Reporting a Vulnerability
Please do **not** open public GitHub issues for security vulnerabilities (authentication bypass, cross-tenant data leak, encryption flaws, DoS/OOM parser bugs).

Instead, report privately via GitHub Security Advisories or email the maintainers directly.

## Security Invariants
- `#![forbid(unsafe_code)]` across all crates
- Constant-time credential verification (`subtle::ConstantTimeEq`)
- Default-deny authentication on both RESP (`:6381`) and Native Binary (`:6382`) ports
- Bounded frame sizes (`DEFAULT_MAX_FRAME_BYTES`) to prevent parser OOM DoS
- Optional per-tenant AES-256-GCM encryption for warm disk slabs
