# red-ad-probe Report: `Contoso Example Corp (00000000-0000-4000-8000-000000000001)`

- **Mode:** `cloud-probe`
- **Generated (UTC):** `2026-12-01T19:37:03.798318+00:00`
- **Total Findings:** `7`

## Severity Summary

| Critical | High | Medium | Low | Info |
| --- | --- | --- | --- | --- |
| 0 | 3 | 4 | 0 | 0 |

## Findings

| ID | Severity | Title | MITRE ATT&CK | OWASP |
| --- | --- | --- | --- | --- |
| `ENTRA-APP-001` | **HIGH** | Insecure Application Redirect URI on 'Legacy Portal App' | Credential Access (TA0006) / Steal Application Access Token | OWASP A01:2021 Broken Access Control |
| `ENTRA-AUTH-001` | **HIGH** | Legacy Authentication Protocols Not Blocked | Initial Access (TA0001) / Valid Accounts | OWASP A07:2021 Identification and Authentication Failures |
| `ENTRA-PRIV-001` | **HIGH** | Stale Enabled Privileged Account: breakglass-old@example.com | Persistence (TA0003) / Valid Accounts | OWASP A07:2021 Identification and Authentication Failures |
| `ENTRA-APP-002` | **MEDIUM** | Implicit Grant Flow Enabled on 'Legacy Portal App' | Credential Access (TA0006) / Steal Application Access Token | OWASP A07:2021 Identification and Authentication Failures |
| `ENTRA-APP-003` | **MEDIUM** | Application 'Legacy Portal App' Requests App-Only Directory/Graph Roles | Privilege Escalation (TA0004) / Account Manipulation | OWASP A01:2021 Broken Access Control |
| `ENTRA-AUTHZ-001` | **MEDIUM** | Permissive External Guest Invitation Policy | Persistence (TA0003) / Create Account | OWASP A01:2021 Broken Access Control |
| `ENTRA-AUTHZ-002` | **MEDIUM** | Non-Admin Users Allowed to Register Applications | Persistence (TA0003) / Account Manipulation | OWASP A05:2021 Security Misconfiguration |

### Finding Details

#### [HIGH] ENTRA-APP-001: Insecure Application Redirect URI on 'Legacy Portal App'

- **Category:** Application Security
- **MITRE ATT&CK:** Credential Access (TA0006) / Steal Application Access Token
- **OWASP:** OWASP A01:2021 Broken Access Control
- **Description:** An Entra ID application registration uses a wildcard or non-localhost plaintext HTTP redirect URI, increasing token interception/redirection risk.
- **Evidence:** `appId=11111111-1111-4111-8111-111111111111; uris=http://portal.example.com/auth/callback (plaintext_http), https://*.example.com/callback (wildcard_uri)`
- **Remediation:** Replace wildcard and HTTP redirect URIs with exact HTTPS endpoints and remove unused legacy reply URLs.

#### [HIGH] ENTRA-AUTH-001: Legacy Authentication Protocols Not Blocked

- **Category:** Authentication Policy
- **MITRE ATT&CK:** Initial Access (TA0001) / Valid Accounts
- **OWASP:** OWASP A07:2021 Identification and Authentication Failures
- **Description:** Neither Security Defaults nor an enabled Conditional Access policy blocks legacy authentication clients (exchangeActiveSync, other), which bypass MFA.
- **Evidence:** `security_defaults.isEnabled=False; enabled_legacy_block_policies=0`
- **Remediation:** Enable a Conditional Access policy targeting All Users and clientAppTypes ['exchangeActiveSync', 'other'] with grant control 'Block' (or enable Security Defaults).

#### [HIGH] ENTRA-PRIV-001: Stale Enabled Privileged Account: breakglass-old@example.com

- **Category:** Privileged Identity
- **MITRE ATT&CK:** Persistence (TA0003) / Valid Accounts
- **OWASP:** OWASP A07:2021 Identification and Authentication Failures
- **Description:** An enabled account holding privileged roles (Global Administrator) has been inactive for more than 90 days.
- **Evidence:** `upn=breakglass-old@example.com; roles=Global Administrator; lastSignIn=2025-01-15T08:30:00Z (685 days ago)`
- **Remediation:** Disable or remove unused privileged accounts, convert standing roles to Privileged Identity Management (PIM) eligible assignments, and rotate credentials.

#### [MEDIUM] ENTRA-APP-002: Implicit Grant Flow Enabled on 'Legacy Portal App'

- **Category:** Application Security
- **MITRE ATT&CK:** Credential Access (TA0006) / Steal Application Access Token
- **OWASP:** OWASP A07:2021 Identification and Authentication Failures
- **Description:** The application enables OAuth 2.0 implicit grant token issuance, exposing tokens in browser URL fragments.
- **Evidence:** `appId=11111111-1111-4111-8111-111111111111; accessToken=True; idToken=True`
- **Remediation:** Migrate the application to Authorization Code Flow with PKCE and disable implicit grant token issuance.

#### [MEDIUM] ENTRA-APP-003: Application 'Legacy Portal App' Requests App-Only Directory/Graph Roles

- **Category:** Application Security
- **MITRE ATT&CK:** Privilege Escalation (TA0004) / Account Manipulation
- **OWASP:** OWASP A01:2021 Broken Access Control
- **Description:** The application declares application-level (Role) API permissions, which operate without a signed-in user context.
- **Evidence:** `appId=11111111-1111-4111-8111-111111111111; role_permission_count=1`
- **Remediation:** Audit whether app-only permissions are strictly required; apply least privilege and prefer delegated permissions where feasible.

#### [MEDIUM] ENTRA-AUTHZ-001: Permissive External Guest Invitation Policy

- **Category:** External Collaboration
- **MITRE ATT&CK:** Persistence (TA0003) / Create Account
- **OWASP:** OWASP A01:2021 Broken Access Control
- **Description:** Guest invitations are permitted for non-admin members or everyone, expanding external shadow-access surface.
- **Evidence:** `allowInvitesFrom=everyone`
- **Remediation:** Restrict allowInvitesFrom to 'adminsAndGuestInviters' or 'none' and enforce guest access reviews.

#### [MEDIUM] ENTRA-AUTHZ-002: Non-Admin Users Allowed to Register Applications

- **Category:** Tenant Configuration
- **MITRE ATT&CK:** Persistence (TA0003) / Account Manipulation
- **OWASP:** OWASP A05:2021 Security Misconfiguration
- **Description:** Default user role permissions allow standard users to register new Entra ID applications, increasing illicit consent/app-abuse risk.
- **Evidence:** `defaultUserRolePermissions.allowedToCreateApps=True`
- **Remediation:** Set 'Users can register applications' (allowedToCreateApps) to False and require admin approval workflows.
