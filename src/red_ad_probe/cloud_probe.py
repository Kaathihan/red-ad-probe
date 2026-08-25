"""Read-only Entra ID / M365 Graph posture prober."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from red_ad_probe.external_recon import HttpGetFn, default_http_get
from red_ad_probe.models import Finding, ProbeResult, Severity

_LEGACY_CLIENT_TYPES = {"exchangeActiveSync", "other"}
_HIGH_RISK_INVITE_POLICIES = {"everyone", "adminsGuestInvitersAndAllMembers"}


def load_tenant_posture(input_path: str | Path) -> dict[str, Any]:
    """Load an exported Entra/M365 tenant posture JSON file."""
    path = Path(input_path)
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Tenant posture JSON root must be an object.")
    return data


def _graph_get_json(
    endpoint: str,
    token: str,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Perform a read-only GET request against Microsoft Graph v1.0."""
    url = f"https://graph.microsoft.com/v1.0{endpoint}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    status, body = http_get(url, headers, timeout)
    if status == 401:
        raise PermissionError("Microsoft Graph returned 401 Unauthorized (check GRAPH_TOKEN).")
    if status == 403:
        raise PermissionError("Microsoft Graph returned 403 Forbidden (insufficient read-only scope).")
    if status != 200:
        raise RuntimeError(f"Microsoft Graph GET {endpoint} failed with HTTP {status}.")
    return json.loads(body)


def fetch_live_graph_posture(
    token: str,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Collect read-only tenant posture data from Microsoft Graph v1.0."""
    if not token or not token.strip():
        raise ValueError("GRAPH_TOKEN is empty or missing.")
    clean_token = token.strip()

    org_resp = _graph_get_json("/organization", clean_token, http_get, timeout)
    orgs = org_resp.get("value", [])
    org = orgs[0] if orgs else {}

    ca_resp = _graph_get_json(
        "/identity/conditionalAccess/policies", clean_token, http_get, timeout
    )
    authz_resp = _graph_get_json(
        "/policies/authorizationPolicy", clean_token, http_get, timeout
    )
    apps_resp = _graph_get_json(
        "/applications?$select=id,appId,displayName,web,spa,publicClient,requiredResourceAccess",
        clean_token,
        http_get,
        timeout,
    )

    sec_defaults: dict[str, Any] = {"isEnabled": False}
    try:
        sec_defaults = _graph_get_json(
            "/policies/identitySecurityDefaultsEnforcementPolicy",
            clean_token,
            http_get,
            timeout,
        )
    except RuntimeError:
        pass

    privileged_users: list[dict[str, Any]] = []
    try:
        roles_resp = _graph_get_json(
            "/directoryRoles?$expand=members($select=id,userPrincipalName,displayName,accountEnabled,signInActivity)",
            clean_token,
            http_get,
            timeout,
        )
        seen_users: dict[str, dict[str, Any]] = {}
        for role in roles_resp.get("value", []):
            role_name = role.get("displayName", "Directory Role")
            for member in role.get("members", []) or []:
                uid = member.get("id")
                if not uid:
                    continue
                if uid not in seen_users:
                    sign_in = member.get("signInActivity") or {}
                    seen_users[uid] = {
                        "id": uid,
                        "userPrincipalName": member.get("userPrincipalName", ""),
                        "displayName": member.get("displayName", ""),
                        "accountEnabled": member.get("accountEnabled", True),
                        "roles": [],
                        "lastSignInDateTime": sign_in.get("lastSignInDateTime", ""),
                    }
                seen_users[uid]["roles"].append(role_name)
        privileged_users = list(seen_users.values())
    except (PermissionError, RuntimeError):
        privileged_users = []

    return {
        "tenant_id": org.get("id", "unknown"),
        "display_name": org.get("displayName", "Unknown Tenant"),
        "verified_domains": org.get("verifiedDomains", []),
        "security_defaults": sec_defaults,
        "conditional_access_policies": ca_resp.get("value", []),
        "authorization_policy": authz_resp,
        "applications": apps_resp.get("value", []),
        "privileged_users": privileged_users,
    }


def _check_legacy_auth(data: dict[str, Any], target: str) -> list[Finding]:
    sec_defaults = data.get("security_defaults") or {}
    if sec_defaults.get("isEnabled") is True:
        return []

    policies = data.get("conditional_access_policies") or []
    for policy in policies:
        if policy.get("state") != "enabled":
            continue
        conditions = policy.get("conditions") or {}
        client_types = set(conditions.get("clientAppTypes") or [])
        grant_controls = (policy.get("grantControls") or {}).get("builtInControls") or []
        if _LEGACY_CLIENT_TYPES.issubset(client_types) and "block" in grant_controls:
            return []

    return [
        Finding(
            id="ENTRA-AUTH-001",
            title="Legacy Authentication Protocols Not Blocked",
            severity=Severity.HIGH,
            category="Authentication Policy",
            description=(
                "Neither Security Defaults nor an enabled Conditional Access policy blocks "
                "legacy authentication clients (exchangeActiveSync, other), which bypass MFA."
            ),
            evidence=(
                f"security_defaults.isEnabled={sec_defaults.get('isEnabled', False)}; "
                f"enabled_legacy_block_policies=0"
            ),
            mitre_attack="Initial Access (TA0001) / Valid Accounts",
            owasp="OWASP A07:2021 Identification and Authentication Failures",
            remediation=(
                "Enable a Conditional Access policy targeting All Users and clientAppTypes "
                "['exchangeActiveSync', 'other'] with grant control 'Block' (or enable Security Defaults)."
            ),
            target=target,
        )
    ]


def _is_insecure_redirect_uri(uri: str) -> str | None:
    if "*" in uri:
        return "wildcard_uri"
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
        return "plaintext_http"
    return None


def _check_applications(data: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    apps = data.get("applications") or []

    for app in apps:
        name = app.get("displayName") or app.get("appId") or app.get("id") or "unknown-app"
        app_id = app.get("appId") or app.get("id") or ""
        web = app.get("web") or {}
        spa = app.get("spa") or {}
        pub = app.get("publicClient") or {}

        all_uris = (
            list(web.get("redirectUris") or [])
            + list(spa.get("redirectUris") or [])
            + list(pub.get("redirectUris") or [])
        )
        bad_uris: list[str] = []
        for uri in all_uris:
            reason = _is_insecure_redirect_uri(str(uri))
            if reason:
                bad_uris.append(f"{uri} ({reason})")

        if bad_uris:
            findings.append(
                Finding(
                    id="ENTRA-APP-001",
                    title=f"Insecure Application Redirect URI on '{name}'",
                    severity=Severity.HIGH,
                    category="Application Security",
                    description=(
                        "An Entra ID application registration uses a wildcard or non-localhost "
                        "plaintext HTTP redirect URI, increasing token interception/redirection risk."
                    ),
                    evidence=f"appId={app_id}; uris={', '.join(bad_uris)}",
                    mitre_attack="Credential Access (TA0006) / Steal Application Access Token",
                    owasp="OWASP A01:2021 Broken Access Control",
                    remediation=(
                        "Replace wildcard and HTTP redirect URIs with exact HTTPS endpoints "
                        "and remove unused legacy reply URLs."
                    ),
                    target=target,
                )
            )

        implicit = web.get("implicitGrantSettings") or {}
        if implicit.get("enableAccessTokenIssuance") or implicit.get("enableIdTokenIssuance"):
            findings.append(
                Finding(
                    id="ENTRA-APP-002",
                    title=f"Implicit Grant Flow Enabled on '{name}'",
                    severity=Severity.MEDIUM,
                    category="Application Security",
                    description=(
                        "The application enables OAuth 2.0 implicit grant token issuance, "
                        "exposing tokens in browser URL fragments."
                    ),
                    evidence=(
                        f"appId={app_id}; "
                        f"accessToken={implicit.get('enableAccessTokenIssuance', False)}; "
                        f"idToken={implicit.get('enableIdTokenIssuance', False)}"
                    ),
                    mitre_attack="Credential Access (TA0006) / Steal Application Access Token",
                    owasp="OWASP A07:2021 Identification and Authentication Failures",
                    remediation=(
                        "Migrate the application to Authorization Code Flow with PKCE and "
                        "disable implicit grant token issuance."
                    ),
                    target=target,
                )
            )

        role_grants = [
            ra
            for res in (app.get("requiredResourceAccess") or [])
            for ra in (res.get("resourceAccess") or [])
            if ra.get("type") == "Role"
        ]
        if role_grants:
            findings.append(
                Finding(
                    id="ENTRA-APP-003",
                    title=f"Application '{name}' Requests App-Only Directory/Graph Roles",
                    severity=Severity.MEDIUM,
                    category="Application Security",
                    description=(
                        "The application declares application-level (Role) API permissions, "
                        "which operate without a signed-in user context."
                    ),
                    evidence=f"appId={app_id}; role_permission_count={len(role_grants)}",
                    mitre_attack="Privilege Escalation (TA0004) / Account Manipulation",
                    owasp="OWASP A01:2021 Broken Access Control",
                    remediation=(
                        "Audit whether app-only permissions are strictly required; apply least "
                        "privilege and prefer delegated permissions where feasible."
                    ),
                    target=target,
                )
            )

    return findings


def _check_authorization_policy(data: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    authz = data.get("authorization_policy") or {}

    invite_policy = str(authz.get("allowInvitesFrom", ""))
    if invite_policy in _HIGH_RISK_INVITE_POLICIES:
        findings.append(
            Finding(
                id="ENTRA-AUTHZ-001",
                title="Permissive External Guest Invitation Policy",
                severity=Severity.MEDIUM,
                category="External Collaboration",
                description=(
                    "Guest invitations are permitted for non-admin members or everyone, "
                    "expanding external shadow-access surface."
                ),
                evidence=f"allowInvitesFrom={invite_policy}",
                mitre_attack="Persistence (TA0003) / Create Account",
                owasp="OWASP A01:2021 Broken Access Control",
                remediation=(
                    "Restrict allowInvitesFrom to 'adminsAndGuestInviters' or 'none' and "
                    "enforce guest access reviews."
                ),
                target=target,
            )
        )

    default_perms = authz.get("defaultUserRolePermissions") or {}
    if default_perms.get("allowedToCreateApps") is True:
        findings.append(
            Finding(
                id="ENTRA-AUTHZ-002",
                title="Non-Admin Users Allowed to Register Applications",
                severity=Severity.MEDIUM,
                category="Tenant Configuration",
                description=(
                    "Default user role permissions allow standard users to register new "
                    "Entra ID applications, increasing illicit consent/app-abuse risk."
                ),
                evidence="defaultUserRolePermissions.allowedToCreateApps=True",
                mitre_attack="Persistence (TA0003) / Account Manipulation",
                owasp="OWASP A05:2021 Security Misconfiguration",
                remediation=(
                    "Set 'Users can register applications' (allowedToCreateApps) to False "
                    "and require admin approval workflows."
                ),
                target=target,
            )
        )

    return findings


def _check_stale_privileged_users(
    data: dict[str, Any],
    target: str,
    stale_days: int = 90,
    now: datetime | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    current_time = now or datetime.now(timezone.utc)
    cutoff = current_time - timedelta(days=stale_days)

    for user in data.get("privileged_users") or []:
        if user.get("accountEnabled") is False:
            continue
        upn = user.get("userPrincipalName") or user.get("displayName") or user.get("id") or "unknown"
        roles = ", ".join(user.get("roles") or ["Privileged Role"])
        last_signin_raw = str(user.get("lastSignInDateTime") or "").strip()

        is_stale = False
        reason = ""
        if not last_signin_raw:
            is_stale = True
            reason = "no recorded sign-in"
        else:
            try:
                last_signin = datetime.fromisoformat(
                    last_signin_raw.replace("Z", "+00:00")
                )
                if last_signin.tzinfo is None:
                    last_signin = last_signin.replace(tzinfo=timezone.utc)
                if last_signin < cutoff:
                    is_stale = True
                    days_ago = (current_time - last_signin).days
                    reason = f"lastSignIn={last_signin_raw} ({days_ago} days ago)"
            except ValueError:
                continue

        if is_stale:
            findings.append(
                Finding(
                    id="ENTRA-PRIV-001",
                    title=f"Stale Enabled Privileged Account: {upn}",
                    severity=Severity.HIGH,
                    category="Privileged Identity",
                    description=(
                        f"An enabled account holding privileged roles ({roles}) has been "
                        f"inactive for more than {stale_days} days."
                    ),
                    evidence=f"upn={upn}; roles={roles}; {reason}",
                    mitre_attack="Persistence (TA0003) / Valid Accounts",
                    owasp="OWASP A07:2021 Identification and Authentication Failures",
                    remediation=(
                        "Disable or remove unused privileged accounts, convert standing roles "
                        "to Privileged Identity Management (PIM) eligible assignments, and rotate credentials."
                    ),
                    target=target,
                )
            )

    return findings


def analyze_tenant_posture(
    data: dict[str, Any],
    stale_days: int = 90,
    now: datetime | None = None,
) -> ProbeResult:
    """Analyze Entra/M365 tenant posture dictionary and return a ProbeResult."""
    tenant_id = str(data.get("tenant_id") or "unknown-tenant")
    display_name = str(data.get("display_name") or tenant_id)
    target = f"{display_name} ({tenant_id})"

    result = ProbeResult(
        target=target,
        metadata={
            "tenant_id": tenant_id,
            "display_name": display_name,
            "verified_domain_count": len(data.get("verified_domains") or []),
            "policy_count": len(data.get("conditional_access_policies") or []),
            "application_count": len(data.get("applications") or []),
            "privileged_user_count": len(data.get("privileged_users") or []),
            "stale_threshold_days": stale_days,
        },
    )

    result.findings.extend(_check_legacy_auth(data, target))
    result.findings.extend(_check_applications(data, target))
    result.findings.extend(_check_authorization_policy(data, target))
    result.findings.extend(
        _check_stale_privileged_users(data, target, stale_days=stale_days, now=now)
    )
    return result


def probe_live_graph(
    stale_days: int = 90,
    http_get: HttpGetFn = default_http_get,
    timeout: float = 15.0,
    now: datetime | None = None,
) -> ProbeResult:
    """Read GRAPH_TOKEN from environment and run read-only live Graph posture checks."""
    token = os.environ.get("GRAPH_TOKEN", "").strip()
    if not token:
        raise ValueError(
            "GRAPH_TOKEN environment variable is required for --live-graph mode."
        )
    data = fetch_live_graph_posture(token, http_get=http_get, timeout=timeout)
    return analyze_tenant_posture(data, stale_days=stale_days, now=now)
