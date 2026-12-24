# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `2.x` (latest) | :white_check_mark: Yes |
| `1.x` | :x: No (upgrade to `2.x`) |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities (authentication bypass, cross-tenant data leak, encryption flaws, wire-protocol parser bugs, or DoS/OOM issues).

Instead, report vulnerabilities privately through either of these channels:
- **GitHub Private Security Advisories:** https://github.com/qorkv/qorkv/security/advisories/new
- **Security Email:** `security@qorkv.com`

### Coordinated Disclosure Policy & SLA
- **Initial Acknowledgement:** Within **48 hours** of receipt.
- **Triage & Severity Assessment:** Within **5 business days**.
- **Patch & Coordinated Disclosure:** We aim to release a verified fix within **30 days** (maximum **90-day** coordinated disclosure window) and credit reporters in the release advisory unless anonymity is requested.

## Security Invariants
- `#![forbid(unsafe_code)]` enforced by CI across every crate in the workspace.
- Constant-time credential verification (`subtle::ConstantTimeEq`) and per-IP brute-force lockout.
- Default-deny authentication on both RESP (`:6381`) and Native Binary (`:6382`) ports.
- Bounded frame sizes (`DEFAULT_MAX_FRAME_BYTES`) to prevent parser OOM DoS.
- Per-slab AES-256-GCM encryption at rest with `ZeroizingKey` RAM wipe and live `QOR.REKEY` rotation.
- Supply-chain verification via `cargo-deny`, `cargo-audit`, OpenSSF Scorecard, and SLSA Build Provenance attestations.
