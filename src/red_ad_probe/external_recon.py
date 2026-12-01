"""Passive and authorized external identity & domain reconnaissance."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import re
import socket
import ssl
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from red_ad_probe.models import Finding, ReconResult, Severity

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

HttpGetFn = Callable[[str, dict[str, str] | None, float], tuple[int, str]]
DohQueryFn = Callable[[str, str, float], dict[str, Any]]
TlsInspectFn = Callable[[str, int, float], dict[str, Any]]


def validate_domain(domain: str) -> str:
    """Validate and normalize a domain name."""
    cleaned = domain.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid domain name: {domain!r}")
    return cleaned


def default_http_get(
    url: str, headers: dict[str, str] | None = None, timeout: float = 10.0
) -> tuple[int, str]:
    """Perform a read-only HTTP GET request using urllib.request."""
    req_headers = {
        "User-Agent": "red-ad-probe/0.1 (authorized-security-assessment)",
        **(headers or {}),
    }
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, body


def default_doh_query(
    name: str, record_type: str, timeout: float = 10.0
) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS (1.1.1.1) for DNS records."""
    params = urllib.parse.urlencode({"name": name, "type": record_type})
    url = f"https://1.1.1.1/dns-query?{params}"
    status, body = default_http_get(
        url,
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
    )
    if status != 200:
        raise RuntimeError(f"DoH query failed with HTTP {status} for {name} {record_type}")
    return json.loads(body)


def default_tls_inspector(
    domain: str, port: int = 443, timeout: float = 10.0
) -> dict[str, Any]:
    """Inspect TLS protocol version, cipher, and peer certificate."""
    context = ssl.create_default_context()
    with socket.create_connection((domain, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert() or {}
            return {
                "version": ssock.version() or "unknown",
                "cipher": ssock.cipher() or ("unknown", "unknown", 0),
                "cert": cert,
            }


def discover_entra_oidc(
    domain: str,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 10.0,
) -> tuple[dict[str, Any], list[Finding], list[str]]:
    """Discover Microsoft Entra ID / OIDC federation metadata for a domain."""
    findings: list[Finding] = []
    errors: list[str] = []
    meta: dict[str, Any] = {"entra_detected": False}

    url = (
        f"https://login.microsoftonline.com/{urllib.parse.quote(domain)}"
        "/v2.0/.well-known/openid-configuration"
    )
    try:
        status, body = http_get(url, {"Accept": "application/json"}, timeout)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"OIDC discovery error for {domain}: {exc}")
        return meta, findings, errors

    if status != 200:
        meta["status"] = status
        return meta, findings, errors

    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        errors.append(f"Invalid OIDC JSON for {domain}: {exc}")
        return meta, findings, errors

    issuer = str(data.get("issuer", ""))
    guid_match = _GUID_RE.search(issuer)
    tenant_id = guid_match.group(0) if guid_match else ""
    meta.update(
        {
            "entra_detected": True,
            "tenant_id": tenant_id,
            "issuer": issuer,
            "tenant_region_scope": data.get("tenant_region_scope", ""),
            "authorization_endpoint": data.get("authorization_endpoint", ""),
            "token_endpoint": data.get("token_endpoint", ""),
        }
    )

    findings.append(
        Finding(
            id="RECON-OIDC-001",
            title="Microsoft Entra ID Tenant Federation Discovered",
            severity=Severity.INFO,
            category="Identity Federation",
            description=(
                "The domain resolves to a public Microsoft Entra ID OIDC discovery "
                "document, confirming cloud identity provider usage and exposing the tenant ID."
            ),
            evidence=f"issuer={issuer}; tenant_id={tenant_id or 'unknown'}",
            mitre_attack="Reconnaissance (TA0043) / Gather Victim Org Information",
            owasp="OWASP A01:2021 Broken Access Control",
            remediation=(
                "Ensure Conditional Access, phishing-resistant MFA, and smart lockout "
                "are enforced because tenant identifiers are publicly discoverable by design."
            ),
            target=domain,
        )
    )
    return meta, findings, errors


def check_security_txt(
    domain: str,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 10.0,
    now: datetime | None = None,
) -> tuple[dict[str, Any], list[Finding], list[str]]:
    """Check presence and validity of RFC 9116 security.txt."""
    findings: list[Finding] = []
    errors: list[str] = []
    meta: dict[str, Any] = {"present": False}
    current_time = now or datetime.now(timezone.utc)

    candidates = [
        f"https://{domain}/.well-known/security.txt",
        f"https://{domain}/security.txt",
    ]
    found_url = ""
    found_body = ""
    for url in candidates:
        try:
            status, body = http_get(url, {"Accept": "text/plain"}, timeout)
            if status == 200 and body.strip():
                found_url = url
                found_body = body
                break
        except Exception as exc:  # noqa: BLE001
            errors.append(f"security.txt fetch error ({url}): {exc}")

    if not found_url:
        findings.append(
            Finding(
                id="RECON-SECTXT-001",
                title="Missing security.txt Vulnerability Disclosure Policy",
                severity=Severity.LOW,
                category="Security Governance",
                description=(
                    "Neither /.well-known/security.txt nor /security.txt returned a valid "
                    "policy document."
                ),
                evidence="HTTP 200 not returned on standard security.txt paths",
                mitre_attack="Reconnaissance (TA0043) / Search Open Websites",
                owasp="OWASP A05:2021 Security Misconfiguration",
                remediation=(
                    "Publish an RFC 9116 compliant security.txt at "
                    "/.well-known/security.txt with Contact and Expires fields."
                ),
                target=domain,
            )
        )
        return meta, findings, errors

    contacts: list[str] = []
    expires_raw = ""
    for line in found_body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.lower().startswith("contact:"):
            contacts.append(stripped.split(":", 1)[1].strip())
        elif stripped.lower().startswith("expires:"):
            expires_raw = stripped.split(":", 1)[1].strip()

    meta.update(
        {
            "present": True,
            "url": found_url,
            "contacts": contacts,
            "expires": expires_raw,
        }
    )

    if expires_raw:
        try:
            parsed_exp = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if parsed_exp.tzinfo is None:
                parsed_exp = parsed_exp.replace(tzinfo=timezone.utc)
            if parsed_exp < current_time:
                findings.append(
                    Finding(
                        id="RECON-SECTXT-002",
                        title="Expired security.txt Policy",
                        severity=Severity.LOW,
                        category="Security Governance",
                        description="The published security.txt Expires timestamp is in the past.",
                        evidence=f"url={found_url}; expires={expires_raw}",
                        mitre_attack="Reconnaissance (TA0043) / Search Open Websites",
                        owasp="OWASP A05:2021 Security Misconfiguration",
                        remediation="Renew the Expires field and verify Contact channels.",
                        target=domain,
                    )
                )
        except ValueError:
            meta["expires_parse_error"] = True

    return meta, findings, errors


def inspect_tls(
    domain: str,
    tls_inspector: TlsInspectFn = default_tls_inspector,
    port: int = 443,
    timeout: float = 10.0,
    now: datetime | None = None,
) -> tuple[dict[str, Any], list[Finding], list[str]]:
    """Inspect TLS protocol version and certificate expiration."""
    findings: list[Finding] = []
    errors: list[str] = []
    meta: dict[str, Any] = {}
    current_time = now or datetime.now(timezone.utc)

    try:
        info = tls_inspector(domain, port, timeout)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"TLS inspection error for {domain}:{port}: {exc}")
        return meta, findings, errors

    version = str(info.get("version", "unknown"))
    cipher = info.get("cipher", ("unknown", "unknown", 0))
    cert = info.get("cert", {}) or {}
    not_after_str = cert.get("notAfter", "")
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

    meta.update(
        {
            "protocol": version,
            "cipher": cipher[0] if isinstance(cipher, (list, tuple)) and cipher else str(cipher),
            "not_after": not_after_str,
            "san_count": len(sans),
        }
    )

    if version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                id="RECON-TLS-001",
                title="Deprecated TLS Protocol Negotiated",
                severity=Severity.HIGH,
                category="Transport Security",
                description=f"The endpoint negotiated {version}, which is deprecated and weak.",
                evidence=f"protocol={version}; cipher={meta['cipher']}",
                mitre_attack="Credential Access (TA0006) / Adversary-in-the-Middle",
                owasp="OWASP A02:2021 Cryptographic Failures",
                remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
                target=f"{domain}:{port}",
            )
        )

    if not_after_str:
        try:
            expires_at = datetime.strptime(
                not_after_str, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            days_left = (expires_at - current_time).days
            meta["days_until_expiry"] = days_left
            if days_left < 0:
                findings.append(
                    Finding(
                        id="RECON-TLS-002",
                        title="Expired TLS Certificate",
                        severity=Severity.CRITICAL,
                        category="Transport Security",
                        description="The server TLS certificate has expired.",
                        evidence=f"notAfter={not_after_str}; days_left={days_left}",
                        mitre_attack="Credential Access (TA0006) / Adversary-in-the-Middle",
                        owasp="OWASP A02:2021 Cryptographic Failures",
                        remediation="Renew and deploy a valid TLS certificate immediately.",
                        target=f"{domain}:{port}",
                    )
                )
            elif days_left < 30:
                findings.append(
                    Finding(
                        id="RECON-TLS-003",
                        title="TLS Certificate Expiring Soon",
                        severity=Severity.HIGH,
                        category="Transport Security",
                        description="The server TLS certificate expires in fewer than 30 days.",
                        evidence=f"notAfter={not_after_str}; days_left={days_left}",
                        mitre_attack="Impact (TA0040) / Service Stop",
                        owasp="OWASP A02:2021 Cryptographic Failures",
                        remediation="Automate certificate renewal (e.g., ACME) before expiry.",
                        target=f"{domain}:{port}",
                    )
                )
        except ValueError:
            meta["cert_date_parse_error"] = True

    return meta, findings, errors


def _extract_txt_records(doh_resp: dict[str, Any]) -> list[str]:
    records: list[str] = []
    for ans in doh_resp.get("Answer", []) or []:
        if ans.get("type") == 16:  # TXT
            raw = str(ans.get("data", "")).strip()
            if raw.startswith('"') and raw.endswith('"'):
                raw = raw[1:-1].replace('" "', "")
            records.append(raw)
    return records


def check_email_spoofing_surface(
    domain: str,
    doh_query: DohQueryFn = default_doh_query,
    timeout: float = 10.0,
) -> tuple[dict[str, Any], list[Finding], list[str]]:
    """Inspect SPF, DMARC, and MX records via DNS-over-HTTPS."""
    findings: list[Finding] = []
    errors: list[str] = []
    meta: dict[str, Any] = {"spf": None, "dmarc": None, "mx": []}

    try:
        txt_resp = doh_query(domain, "TXT", timeout)
        txt_records = _extract_txt_records(txt_resp)
        spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
        meta["spf"] = spf_records[0] if spf_records else None
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DoH TXT query error for {domain}: {exc}")
        spf_records = []

    try:
        dmarc_resp = doh_query(f"_dmarc.{domain}", "TXT", timeout)
        dmarc_records = [
            r
            for r in _extract_txt_records(dmarc_resp)
            if r.lower().startswith("v=dmarc1")
        ]
        meta["dmarc"] = dmarc_records[0] if dmarc_records else None
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DoH DMARC query error for {domain}: {exc}")
        dmarc_records = []

    try:
        mx_resp = doh_query(domain, "MX", timeout)
        meta["mx"] = [
            str(ans.get("data", "")).strip()
            for ans in (mx_resp.get("Answer", []) or [])
            if ans.get("type") == 15
        ]
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DoH MX query error for {domain}: {exc}")

    # Evaluate SPF
    if not spf_records and not errors:
        findings.append(
            Finding(
                id="RECON-EMAIL-001",
                title="Missing SPF Record",
                severity=Severity.HIGH,
                category="Email Spoofing Surface",
                description="No v=spf1 TXT record was found for the domain.",
                evidence=f"domain={domain}; spf=missing",
                mitre_attack="Initial Access (TA0001) / Phishing",
                owasp="OWASP A05:2021 Security Misconfiguration",
                remediation="Publish a strict SPF record ending with '-all' authorizing only legitimate senders.",
                target=domain,
            )
        )
    elif spf_records:
        spf = spf_records[0].lower()
        if "+all" in spf:
            findings.append(
                Finding(
                    id="RECON-EMAIL-002",
                    title="Permissive SPF (+all) Allows Arbitrary Senders",
                    severity=Severity.CRITICAL,
                    category="Email Spoofing Surface",
                    description="The SPF record ends with +all, authorizing any IP to send mail for the domain.",
                    evidence=spf_records[0],
                    mitre_attack="Initial Access (TA0001) / Phishing",
                    owasp="OWASP A05:2021 Security Misconfiguration",
                    remediation="Replace '+all' with '-all' (hardfail) and audit authorized IP ranges.",
                    target=domain,
                )
            )
        elif "~all" in spf or "?all" in spf:
            findings.append(
                Finding(
                    id="RECON-EMAIL-003",
                    title="Weak SPF Enforcement (~all or ?all)",
                    severity=Severity.LOW,
                    category="Email Spoofing Surface",
                    description="The SPF record uses softfail (~all) or neutral (?all) rather than hardfail (-all).",
                    evidence=spf_records[0],
                    mitre_attack="Initial Access (TA0001) / Phishing",
                    owasp="OWASP A05:2021 Security Misconfiguration",
                    remediation="Transition SPF policy to '-all' once all legitimate mailers are verified.",
                    target=domain,
                )
            )

    # Evaluate DMARC
    if not dmarc_records and not errors:
        findings.append(
            Finding(
                id="RECON-EMAIL-004",
                title="Missing DMARC Record",
                severity=Severity.HIGH,
                category="Email Spoofing Surface",
                description="No v=dmarc1 TXT record was found at _dmarc.<domain>.",
                evidence=f"_dmarc.{domain}=missing",
                mitre_attack="Initial Access (TA0001) / Phishing",
                owasp="OWASP A05:2021 Security Misconfiguration",
                remediation="Publish a DMARC record with p=quarantine or p=reject and rua reporting.",
                target=domain,
            )
        )
    elif dmarc_records:
        dmarc = dmarc_records[0].lower()
        if re.search(r"\bp=none\b", dmarc):
            findings.append(
                Finding(
                    id="RECON-EMAIL-005",
                    title="DMARC Policy Set to Monitor-Only (p=none)",
                    severity=Severity.MEDIUM,
                    category="Email Spoofing Surface",
                    description="DMARC is configured with p=none, which does not block spoofed email.",
                    evidence=dmarc_records[0],
                    mitre_attack="Initial Access (TA0001) / Phishing",
                    owasp="OWASP A05:2021 Security Misconfiguration",
                    remediation="Enforce DMARC by moving from p=none to p=quarantine and ultimately p=reject.",
                    target=domain,
                )
            )

    return meta, findings, errors


def run_external_recon(
    domain: str,
    timeout: float = 10.0,
    http_get: HttpGetFn = default_http_get,
    doh_query: DohQueryFn = default_doh_query,
    tls_inspector: TlsInspectFn = default_tls_inspector,
    now: datetime | None = None,
) -> ReconResult:
    """Execute all passive/authorized external reconnaissance checks for a domain."""
    normalized = validate_domain(domain)
    result = ReconResult(target=normalized)

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_oidc = pool.submit(
            discover_entra_oidc, normalized, http_get=http_get, timeout=timeout
        )
        f_sec = pool.submit(
            check_security_txt, normalized, http_get=http_get, timeout=timeout, now=now
        )
        f_tls = pool.submit(
            inspect_tls, normalized, tls_inspector=tls_inspector, timeout=timeout, now=now
        )
        f_email = pool.submit(
            check_email_spoofing_surface, normalized, doh_query=doh_query, timeout=timeout
        )
        oidc_meta, oidc_findings, oidc_errors = f_oidc.result()
        sectxt_meta, sectxt_findings, sectxt_errors = f_sec.result()
        tls_meta, tls_findings, tls_errors = f_tls.result()
        email_meta, email_findings, email_errors = f_email.result()

    result.metadata = {
        "oidc": oidc_meta,
        "security_txt": sectxt_meta,
        "tls": tls_meta,
        "email": email_meta,
    }
    result.findings.extend(
        oidc_findings + sectxt_findings + tls_findings + email_findings
    )
    result.errors.extend(oidc_errors + sectxt_errors + tls_errors + email_errors)
    return result
