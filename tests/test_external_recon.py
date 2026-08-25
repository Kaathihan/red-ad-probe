"""Unit tests for external_recon module (offline, deterministic)."""

from __future__ import annotations

from datetime import datetime, timezone
import json

import pytest

from red_ad_probe.external_recon import (
    check_email_spoofing_surface,
    check_security_txt,
    discover_entra_oidc,
    inspect_tls,
    run_external_recon,
    validate_domain,
)
from red_ad_probe.models import Severity


FIXED_NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_validate_domain_normalizes_and_rejects_invalid() -> None:
    assert validate_domain("  Example.COM. ") == "example.com"
    with pytest.raises(ValueError):
        validate_domain("not a domain!")
    with pytest.raises(ValueError):
        validate_domain("https://example.com/path")


def test_discover_entra_oidc_detected() -> None:
    def fake_get(url: str, headers: dict[str, str] | None, timeout: float) -> tuple[int, str]:
        assert "login.microsoftonline.com/example.com/v2.0/.well-known/openid-configuration" in url
        payload = {
            "issuer": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "tenant_region_scope": "NA",
            "authorization_endpoint": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize",
            "token_endpoint": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token",
        }
        return 200, json.dumps(payload)

    meta, findings, errors = discover_entra_oidc("example.com", http_get=fake_get)
    assert not errors
    assert meta["entra_detected"] is True
    assert meta["tenant_id"] == "11111111-2222-3333-4444-555555555555"
    assert len(findings) == 1
    assert findings[0].id == "RECON-OIDC-001"
    assert findings[0].severity == Severity.INFO


def test_check_security_txt_missing_and_expired() -> None:
    def fake_missing(url: str, headers: dict[str, str] | None, timeout: float) -> tuple[int, str]:
        return 404, ""

    meta, findings, errors = check_security_txt("example.com", http_get=fake_missing, now=FIXED_NOW)
    assert not errors
    assert meta["present"] is False
    assert findings[0].id == "RECON-SECTXT-001"

    def fake_expired(url: str, headers: dict[str, str] | None, timeout: float) -> tuple[int, str]:
        return 200, "Contact: mailto:sec@example.com\nExpires: 2025-01-01T00:00:00Z\n"

    meta2, findings2, errors2 = check_security_txt("example.com", http_get=fake_expired, now=FIXED_NOW)
    assert not errors2
    assert meta2["present"] is True
    assert findings2[0].id == "RECON-SECTXT-002"


def test_inspect_tls_flags_deprecated_and_expiring_cert() -> None:
    def fake_tls_bad(domain: str, port: int, timeout: float) -> dict:
        return {
            "version": "TLSv1.1",
            "cipher": ("AES128-SHA", "TLSv1.1", 128),
            "cert": {
                "notAfter": "Dec 15 00:00:00 2026 GMT",
                "subjectAltName": (("DNS", domain),),
            },
        }

    meta, findings, errors = inspect_tls("example.com", tls_inspector=fake_tls_bad, now=FIXED_NOW)
    assert not errors
    assert meta["days_until_expiry"] == 13
    ids = {f.id for f in findings}
    assert "RECON-TLS-001" in ids
    assert "RECON-TLS-003" in ids


def test_email_spoofing_surface_weak_and_compliant() -> None:
    def fake_doh_weak(name: str, rtype: str, timeout: float) -> dict:
        if rtype == "TXT" and name == "example.com":
            return {"Answer": [{"type": 16, "data": '"v=spf1 include:spf.example.net +all"'}]}
        if rtype == "TXT" and name == "_dmarc.example.com":
            return {"Answer": [{"type": 16, "data": '"v=DMARC1; p=none; rua=mailto:dmarc@example.com"'}]}
        return {"Answer": [{"type": 15, "data": "10 mail.example.com."}]}

    meta, findings, errors = check_email_spoofing_surface("example.com", doh_query=fake_doh_weak)
    assert not errors
    ids = {f.id for f in findings}
    assert "RECON-EMAIL-002" in ids
    assert "RECON-EMAIL-005" in ids

    def fake_doh_strict(name: str, rtype: str, timeout: float) -> dict:
        if rtype == "TXT" and name == "example.com":
            return {"Answer": [{"type": 16, "data": '"v=spf1 -all"'}]}
        if rtype == "TXT" and name == "_dmarc.example.com":
            return {"Answer": [{"type": 16, "data": '"v=DMARC1; p=reject;"'}]}
        return {"Answer": []}

    _, findings_strict, errors_strict = check_email_spoofing_surface("example.com", doh_query=fake_doh_strict)
    assert not errors_strict
    assert findings_strict == []


def test_run_external_recon_end_to_end_mocked() -> None:
    def fake_get(url: str, headers: dict[str, str] | None, timeout: float) -> tuple[int, str]:
        if "openid-configuration" in url:
            return 404, "{}"
        return 200, "Contact: mailto:sec@example.com\nExpires: 2027-12-31T00:00:00Z\n"

    def fake_doh(name: str, rtype: str, timeout: float) -> dict:
        if rtype == "TXT" and name == "example.com":
            return {"Answer": [{"type": 16, "data": '"v=spf1 ~all"'}]}
        if rtype == "TXT" and name == "_dmarc.example.com":
            return {"Answer": []}
        return {"Answer": []}

    def fake_tls(domain: str, port: int, timeout: float) -> dict:
        return {
            "version": "TLSv1.3",
            "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            "cert": {"notAfter": "Dec 01 00:00:00 2027 GMT", "subjectAltName": (("DNS", domain),)},
        }

    result = run_external_recon(
        "example.com",
        http_get=fake_get,
        doh_query=fake_doh,
        tls_inspector=fake_tls,
        now=FIXED_NOW,
    )
    assert result.target == "example.com"
    assert not result.errors
    ids = {f.id for f in result.findings}
    assert ids == {"RECON-EMAIL-003", "RECON-EMAIL-004"}
