# red-ad-probe

> [!IMPORTANT]
> **Authorized Use Only:** `red-ad-probe` is a strictly read-only, non-destructive reconnaissance and cloud identity posture assessment tool designed for authorized penetration testing, red-team engagements, and defensive auditing. Only run this tool against domains and Microsoft Entra ID / M365 tenants for which you have explicit written authorization.

`red-ad-probe` is a zero-dependency Python (>=3.11) CLI tool that inspects:
1. **External Identity & Domain Attack Surface (`recon`)**:
   - Microsoft Entra ID / OIDC federation discovery (`login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration`)
   - RFC 9116 `security.txt` presence and expiration
   - TLS protocol version and certificate expiration inspection
   - Email spoofing surface (SPF, DMARC, MX) via DNS-over-HTTPS (`1.1.1.1/dns-query`)
2. **Cloud Identity Posture (`probe-tenant`)**:
   - Offline analysis of exported tenant posture JSON (`--input`) or live read-only Microsoft Graph v1.0 queries (`--live-graph` via `GRAPH_TOKEN`)
   - Legacy authentication blocking (Security Defaults / Conditional Access)
   - Insecure or over-privileged application redirect URIs, implicit grant, and app-only roles
   - Permissive guest invitation policies and non-admin app registration settings
   - Stale enabled privileged accounts

Every finding maps to **MITRE ATT&CK**, **OWASP Top 10**, and concrete **remediation steps**.

## Architecture

```mermaid
flowchart LR
    CLI["red-ad-probe CLI"] --> RECON["External Recon (stdlib HTTP/TLS/DoH)"]
    CLI --> PROBE["Cloud Posture Prober (JSON / Read-Only Graph)"]
    RECON --> MAP["MITRE ATT&CK + OWASP Mapper"]
    PROBE --> MAP
    MAP --> OUT["Markdown & JSON Reports"]
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart

### 1. Generate a sample tenant posture fixture

```bash
red-ad-probe init-sample --out tenant-posture.json
```

### 2. Run external reconnaissance on an authorized domain

```bash
red-ad-probe recon --domain example.com --md recon.md --json recon.json
```

### 3. Probe tenant posture (offline JSON or live read-only Graph)

```bash
# Offline JSON analysis
red-ad-probe probe-tenant --input tenant-posture.json --md findings.md --json findings.json

# Live read-only Microsoft Graph v1.0 analysis
export GRAPH_TOKEN="<read-only-bearer-token>"
red-ad-probe probe-tenant --live-graph --md findings.md --json findings.json
```

## Security

See [SECURITY.md](SECURITY.md) for our threat model, OWASP/MITRE/CIS control mappings, secrets handling, and vulnerability reporting instructions.
