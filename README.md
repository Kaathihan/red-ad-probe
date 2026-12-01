# red-ad-probe

[![CI](https://github.com/Kaathihan/red-ad-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/red-ad-probe/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/red-ad-probe/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/red-ad-probe/actions/workflows/codeql.yml)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img alt="red-ad-probe preview" src="assets/hero-light.svg" width="100%">
</picture>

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

## Why It Exists

Before an authorized engagement—or during an MSP tenant onboarding security baseline—engineers need a fast, auditable way to enumerate external identity federation, email spoofing exposure, and Entra ID misconfigurations without deploying heavy agents or risking state-changing API calls. **red-ad-probe** performs strictly read-only checks with zero external runtime dependencies and produces structured Markdown and JSON reports ready for client delivery.

## Architecture

```mermaid
flowchart LR
    CLI["red-ad-probe CLI"] --> RECON["External Recon<br/>(stdlib HTTP / TLS / DoH)"]
    CLI --> PROBE["Cloud Posture Prober<br/>(JSON / Read-Only Graph)"]
    RECON --> MAP["MITRE ATT&CK + OWASP Mapper"]
    PROBE --> MAP
    MAP --> OUT["Markdown & JSON Reports"]
```

## Installation

Requires Python 3.11 or newer.

### Linux / macOS

```bash
git clone https://github.com/Kaathihan/red-ad-probe.git && cd red-ad-probe
python3 -m venv .venv
.venv/bin/pip install -e .
```

### Windows (PowerShell)

```powershell
git clone https://github.com/Kaathihan/red-ad-probe.git; cd red-ad-probe
python -m venv .venv
.venv\Scripts\pip install -e .
```

## Quickstart & Usage

### 1. Generate a Sample Tenant Posture Fixture

```bash
.venv/bin/red-ad-probe init-sample --out tenant-posture.json
```

### 2. Run External Reconnaissance on an Authorized Domain

```bash
.venv/bin/red-ad-probe recon --domain example.com --md recon.md --json recon.json
```

### 3. Probe Tenant Posture (Offline JSON or Live Read-Only Graph)

```bash
# Offline JSON analysis
.venv/bin/red-ad-probe probe-tenant --input tenant-posture.json --md findings.md --json findings.json

# Live read-only Microsoft Graph v1.0 analysis
export GRAPH_TOKEN="<read-only-bearer-token>"
.venv/bin/red-ad-probe probe-tenant --live-graph --md findings.md --json findings.json
```

### Sample CLI Output

```text
$ .venv/bin/red-ad-probe init-sample --out tenant-posture.json
Wrote sample tenant posture fixture to tenant-posture.json

$ .venv/bin/red-ad-probe probe-tenant --input tenant-posture.json --md findings.md --json findings.json
[cloud-probe] target=Contoso Example Corp (00000000-0000-4000-8000-000000000001) findings=7 (critical=0, high=3, medium=4, low=0, info=0)
```

## Animated Terminal Demo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.svg">
  <img alt="red-ad-probe animated terminal demo" src="assets/demo-light.svg" width="100%">
</picture>

## Runnable Examples

- **Bash (Linux / macOS)**: [`examples/demo.sh`](examples/demo.sh) — generates a sample tenant posture fixture in `/tmp/red-ad-probe-demo` and runs `probe-tenant`
- **PowerShell (Windows)**: [`examples/demo.ps1`](examples/demo.ps1) — generates a sample tenant posture fixture in `$env:TEMP\red-ad-probe-demo` and runs `probe-tenant`
- **Sample Output Report**: [`examples/sample-probe-report.md`](examples/sample-probe-report.md) — real Markdown posture report generated from the sample tenant fixture

## Field Use Cases

### 1. Pre-Engagement External Identity & Spoofing Surface Recon
- **Scenario**: Before an authorized red team engagement, an operator needs to verify whether a target domain federates with Microsoft Entra ID, enforces DMARC/SPF, and exposes valid TLS and `security.txt` metadata.
- **Command**:
  ```bash
  .venv/bin/red-ad-probe recon --domain authorized-target.com --md recon.md --json recon.json
  ```
- **Outcome**: Produces a read-only external attack surface report covering OIDC federation discovery, DoH-backed SPF/DMARC/MX records, TLS certificate health, and RFC 9116 `security.txt` posture.

### 2. Offline Entra ID Tenant Posture Baseline for MSP Onboarding
- **Scenario**: A security engineer receives an exported tenant configuration JSON during a client onboarding review and needs to identify identity misconfigurations without live API access.
- **Command**:
  ```bash
  .venv/bin/red-ad-probe probe-tenant --input tenant-posture.json --md posture-findings.md --json posture-findings.json
  ```
- **Outcome**: Flags unblocked legacy authentication (`T1110.003`), insecure app redirect URIs (`T1550.001`), stale privileged accounts (`T1078.004`), and permissive guest/consent settings mapped to MITRE ATT&CK and OWASP Top 10.

### 3. Live Read-Only Cloud Identity Audit via Microsoft Graph
- **Scenario**: During a purple-team posture review with a read-only `GRAPH_TOKEN`, an auditor needs live verification of Conditional Access, app registrations, and privileged user hygiene.
- **Command**:
  ```bash
  export GRAPH_TOKEN="<read-only-bearer-token>"
  .venv/bin/red-ad-probe probe-tenant --live-graph --md live-findings.md --json live-findings.json
  ```
- **Outcome**: Executes strictly non-destructive Graph v1.0 `GET` queries and delivers prioritized remediation steps ready for client handoff.

## Testing

Install development dependencies and run the test suite:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for our threat model, OWASP/MITRE/CIS control mappings, secrets handling, and vulnerability reporting instructions.
