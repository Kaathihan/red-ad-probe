# red-ad-probe

[![CI](https://github.com/Kaathihan/red-ad-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/red-ad-probe/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/red-ad-probe/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/red-ad-probe/actions/workflows/codeql.yml)

`red-ad-probe` is a zero-dependency Python 3.11+ CLI for read-only external identity reconnaissance and Microsoft Entra ID posture checks. It audits domain federation, DNS email controls, TLS certificates, and tenant configuration (from exported JSON or live read-only Microsoft Graph `GET` queries), mapping every finding to MITRE ATT&CK, OWASP Top 10, and remediation steps.

> [!IMPORTANT]
> Authorized use only. Run `red-ad-probe` only against domains and Microsoft Entra ID / M365 tenants you have explicit written permission to assess.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.svg">
  <img alt="red-ad-probe animated terminal demo" src="assets/demo-light.svg" width="100%">
</picture>

## What it checks

- Entra ID / OIDC federation discovery (`openid-configuration`), TLS version, certificate expiry, and RFC 9116 `security.txt`
- SPF, DMARC, and MX email spoofing surface over DNS-over-HTTPS (`1.1.1.1/dns-query`)
- Unblocked legacy authentication via Security Defaults or Conditional Access (`T1110.003`)
- Insecure application redirect URIs, implicit grant, and over-privileged app-only roles (`T1550.001`)
- Permissive guest invitation policies, non-admin app registration settings, and stale enabled privileged accounts (`T1078.004`)

## Setup

Requires Python 3.11 or newer. No external runtime dependencies.

macOS / Linux:

```bash
git clone https://github.com/Kaathihan/red-ad-probe.git && cd red-ad-probe
python3 -m venv .venv && .venv/bin/pip install -e .
```

Windows (PowerShell):

```powershell
git clone https://github.com/Kaathihan/red-ad-probe.git; cd red-ad-probe
python -m venv .venv; .venv\Scripts\pip install -e .
```

## Usage

```bash
# Generate a sample tenant posture fixture
.venv/bin/red-ad-probe init-sample --out tenant-posture.json

# Run external recon on an authorized domain
.venv/bin/red-ad-probe recon --domain example.com --md recon.md --json recon.json

# Probe exported tenant posture JSON
.venv/bin/red-ad-probe probe-tenant --input tenant-posture.json --md findings.md --json findings.json

# Probe live read-only Microsoft Graph v1.0
export GRAPH_TOKEN="<read-only-bearer-token>"
.venv/bin/red-ad-probe probe-tenant --live-graph --md findings.md --json findings.json
```

Runnable examples: [examples/demo.sh](examples/demo.sh), [examples/demo.ps1](examples/demo.ps1), and [examples/sample-probe-report.md](examples/sample-probe-report.md).

## Architecture

```mermaid
flowchart LR
    CLI["red-ad-probe CLI"] --> RECON["External Recon<br/>(stdlib HTTP / TLS / DoH)"]
    CLI --> PROBE["Cloud Posture Prober<br/>(JSON / Read-Only Graph)"]
    RECON --> MAP["MITRE ATT&CK + OWASP Mapper"]
    PROBE --> MAP
    MAP --> OUT["Markdown & JSON Reports"]
```

## Tests

14 tests pass:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, secrets handling, and vulnerability reporting.
