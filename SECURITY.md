# Security Policy

## Scope & Threat Model

`red-ad-probe` is a **strictly read-only, non-destructive** security assessment CLI built exclusively on the Python standard library.

- **Network Exposure**:
  - `recon` sends read-only `GET` requests to target OIDC discovery endpoints, `security.txt`, Cloudflare DNS-over-HTTPS (`1.1.1.1/dns-query`), and performs a standard TLS handshake on TCP/443.
  - `probe-tenant --live-graph` sends read-only `GET` requests to `https://graph.microsoft.com/v1.0/...`.
  - No state-modifying (`POST`, `PUT`, `PATCH`, `DELETE`) requests, brute-forcing, or active exploitation are performed.
- **Untrusted Input Handling**:
  - External JSON/HTTP/DNS/TLS responses are parsed defensively with timeouts and strict schema checks; malformed responses are recorded as non-fatal errors without code execution.
  - Domain inputs are validated against a strict hostname regex before constructing URLs or opening sockets.

## Controls Alignment

Findings produced by `red-ad-probe` map to:
- **MITRE ATT&CK**: Reconnaissance (`TA0043`), Initial Access (`TA0001`), Persistence (`TA0003`), Privilege Escalation (`TA0004`), Credential Access (`TA0006`).
- **OWASP Top 10 (2021)**: `A01:2021` Broken Access Control, `A02:2021` Cryptographic Failures, `A05:2021` Security Misconfiguration, `A07:2021` Identification and Authentication Failures.
- **CIS Microsoft 365 Foundations Benchmark**: Legacy authentication blocking, guest invite restrictions, user app registration restrictions, and privileged account hygiene.

## Secrets Handling

- In `--live-graph` mode, the Microsoft Graph bearer token is read **only** from the `GRAPH_TOKEN` environment variable.
- Passing tokens via CLI flags is intentionally unsupported to prevent exposure in shell history or process listings (`ps`).
- `GRAPH_TOKEN` is never logged, included in error messages, or written to Markdown/JSON reports.
- Use least-privilege, read-only Microsoft Graph scopes (e.g., `Policy.Read.All`, `Application.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`) with short-lived tokens.

## Known Limitations

- `recon` relies on public DNS-over-HTTPS (`1.1.1.1`) and direct TCP/443 TLS connectivity; environments behind strict egress proxies or split-horizon DNS may observe incomplete results.
- `probe-tenant --live-graph` requires `AuditLog.Read.All` (in addition to directory/policy read scopes) to retrieve `signInActivity` for stale privileged account detection. If unavailable, other posture checks still run.

## Reporting a Vulnerability

If you discover a security vulnerability in `red-ad-probe`, please report it privately via GitHub Security Advisories:

- [Report a Vulnerability](/security/advisories/new)
