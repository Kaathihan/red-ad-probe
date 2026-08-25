"""Unit tests for cloud_probe module (offline & mocked live Graph)."""

from __future__ import annotations

from datetime import datetime, timezone
import json

import pytest

from red_ad_probe.cloud_probe import (
    analyze_tenant_posture,
    fetch_live_graph_posture,
    probe_live_graph,
)
from red_ad_probe.fixtures import get_sample_posture


FIXED_NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_sample_posture_triggers_expected_findings() -> None:
    data = get_sample_posture()
    result = analyze_tenant_posture(data, stale_days=90, now=FIXED_NOW)
    ids = {f.id for f in result.findings}

    assert "ENTRA-AUTH-001" in ids
    assert "ENTRA-APP-001" in ids
    assert "ENTRA-APP-002" in ids
    assert "ENTRA-APP-003" in ids
    assert "ENTRA-AUTHZ-001" in ids
    assert "ENTRA-AUTHZ-002" in ids
    assert "ENTRA-PRIV-001" in ids

    for finding in result.findings:
        assert finding.mitre_attack
        assert finding.owasp
        assert finding.remediation


def test_compliant_tenant_has_zero_findings() -> None:
    compliant = {
        "tenant_id": "00000000-0000-4000-8000-000000000002",
        "display_name": "Hardened Tenant",
        "verified_domains": [{"name": "hardened.example"}],
        "security_defaults": {"isEnabled": False},
        "conditional_access_policies": [
            {
                "id": "ca-block-legacy",
                "displayName": "Block Legacy Auth",
                "state": "enabled",
                "conditions": {
                    "clientAppTypes": ["exchangeActiveSync", "other"],
                },
                "grantControls": {"builtInControls": ["block"]},
            }
        ],
        "authorization_policy": {
            "allowInvitesFrom": "adminsAndGuestInviters",
            "defaultUserRolePermissions": {"allowedToCreateApps": False},
        },
        "applications": [
            {
                "id": "app-1",
                "appId": "app-1",
                "displayName": "Local Dev & Prod App",
                "web": {
                    "redirectUris": [
                        "https://app.hardened.example/callback",
                        "http://localhost:8080/callback",
                    ],
                    "implicitGrantSettings": {
                        "enableAccessTokenIssuance": False,
                        "enableIdTokenIssuance": False,
                    },
                },
                "spa": {"redirectUris": []},
                "publicClient": {"redirectUris": []},
                "requiredResourceAccess": [],
            }
        ],
        "privileged_users": [
            {
                "id": "u-1",
                "userPrincipalName": "admin@hardened.example",
                "accountEnabled": True,
                "roles": ["Global Administrator"],
                "lastSignInDateTime": "2026-11-30T10:00:00Z",
            }
        ],
    }

    result = analyze_tenant_posture(compliant, stale_days=90, now=FIXED_NOW)
    assert result.findings == []


def test_live_graph_missing_token_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAPH_TOKEN", raising=False)
    with pytest.raises(ValueError, match="GRAPH_TOKEN"):
        probe_live_graph()


def test_fetch_live_graph_posture_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_graph_get(url: str, headers: dict[str, str] | None, timeout: float) -> tuple[int, str]:
        assert headers is not None
        assert headers.get("Authorization") == "Bearer test-token-value"
        if url.endswith("/organization"):
            return 200, json.dumps({"value": [{"id": "t-1", "displayName": "Live Corp", "verifiedDomains": []}]})
        if url.endswith("/identity/conditionalAccess/policies"):
            return 200, json.dumps({"value": []})
        if url.endswith("/policies/authorizationPolicy"):
            return 200, json.dumps({"allowInvitesFrom": "everyone", "defaultUserRolePermissions": {"allowedToCreateApps": False}})
        if "/applications" in url:
            return 200, json.dumps({"value": []})
        if "identitySecurityDefaultsEnforcementPolicy" in url:
            return 200, json.dumps({"isEnabled": False})
        if "/directoryRoles" in url:
            return 200, json.dumps({"value": []})
        return 404, "{}"

    monkeypatch.setenv("GRAPH_TOKEN", "test-token-value")
    result = probe_live_graph(http_get=fake_graph_get, now=FIXED_NOW)
    ids = {f.id for f in result.findings}
    assert "ENTRA-AUTH-001" in ids
    assert "ENTRA-AUTHZ-001" in ids


def test_fetch_live_graph_401_raises() -> None:
    def fake_401(url: str, headers: dict[str, str] | None, timeout: float) -> tuple[int, str]:
        return 401, '{"error": "InvalidAuthenticationToken"}'

    with pytest.raises(PermissionError, match="401"):
        fetch_live_graph_posture("expired-token", http_get=fake_401)
