"""Sample Entra/M365 tenant posture fixtures for offline testing and demos."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

SAMPLE_TENANT_POSTURE: dict[str, Any] = {
    "tenant_id": "00000000-0000-4000-8000-000000000001",
    "display_name": "Contoso Example Corp",
    "verified_domains": [
        {"name": "example.com", "isDefault": True, "isInitial": False},
        {"name": "example.onmicrosoft.com", "isDefault": False, "isInitial": True},
    ],
    "security_defaults": {
        "isEnabled": False,
    },
    "conditional_access_policies": [
        {
            "id": "ca-policy-001",
            "displayName": "Require MFA for Admins",
            "state": "enabled",
            "conditions": {
                "clientAppTypes": ["browser", "mobileAppsAndDesktopClients"],
                "users": {"includeRoles": ["62e90394-69f5-4237-9190-012177145e10"]},
            },
            "grantControls": {"builtInControls": ["mfa"]},
        },
        {
            "id": "ca-policy-002",
            "displayName": "Block Legacy Authentication (Report-Only)",
            "state": "enabledForReportingButNotEnforced",
            "conditions": {
                "clientAppTypes": ["exchangeActiveSync", "other"],
                "users": {"includeUsers": ["All"]},
            },
            "grantControls": {"builtInControls": ["block"]},
        },
    ],
    "authorization_policy": {
        "allowInvitesFrom": "everyone",
        "defaultUserRolePermissions": {
            "allowedToCreateApps": True,
            "allowedToCreateSecurityGroups": True,
            "allowedToReadOtherUsers": True,
        },
    },
    "applications": [
        {
            "id": "app-obj-001",
            "appId": "11111111-1111-4111-8111-111111111111",
            "displayName": "Legacy Portal App",
            "web": {
                "redirectUris": [
                    "http://portal.example.com/auth/callback",
                    "https://*.example.com/callback",
                ],
                "implicitGrantSettings": {
                    "enableAccessTokenIssuance": True,
                    "enableIdTokenIssuance": True,
                },
            },
            "spa": {"redirectUris": []},
            "publicClient": {"redirectUris": []},
            "requiredResourceAccess": [
                {
                    "resourceAppId": "00000003-0000-0000-c000-000000000000",
                    "resourceAccess": [
                        {"id": "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9", "type": "Role"},
                    ],
                }
            ],
        },
        {
            "id": "app-obj-002",
            "appId": "22222222-2222-4222-8222-222222222222",
            "displayName": "Modern Read-Only Dashboard",
            "web": {
                "redirectUris": ["https://dashboard.example.com/signin-oidc"],
                "implicitGrantSettings": {
                    "enableAccessTokenIssuance": False,
                    "enableIdTokenIssuance": False,
                },
            },
            "spa": {"redirectUris": []},
            "publicClient": {"redirectUris": []},
            "requiredResourceAccess": [],
        },
    ],
    "privileged_users": [
        {
            "id": "user-admin-001",
            "userPrincipalName": "breakglass-old@example.com",
            "displayName": "Legacy Breakglass Admin",
            "accountEnabled": True,
            "roles": ["Global Administrator"],
            "lastSignInDateTime": "2025-01-15T08:30:00Z",
        },
        {
            "id": "user-admin-002",
            "userPrincipalName": "secops-admin@example.com",
            "displayName": "Active SecOps Admin",
            "accountEnabled": True,
            "roles": ["Security Administrator"],
            "lastSignInDateTime": "2026-11-28T14:20:00Z",
        },
    ],
}


def get_sample_posture() -> dict[str, Any]:
    """Return a deep copy of the sample tenant posture fixture."""
    return copy.deepcopy(SAMPLE_TENANT_POSTURE)


def write_sample_posture(output_path: str | Path) -> Path:
    """Write the sample tenant posture JSON fixture to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(SAMPLE_TENANT_POSTURE, indent=2) + "\n",
        encoding="utf-8",
    )
    return path
