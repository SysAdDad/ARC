# OIDC login and action confirmation (development)

OIDC is optional and disabled by default. With SSO enabled, authorized users may
confirm actions through the configured OIDC provider or use the local ARC
administrator password. With SSO disabled, ARC keeps its existing password flow.
The integration uses OIDC rather than provider-specific password APIs; ARC never
collects the SSO password. Authentik is the currently tested deployment.

Configure these variables on ARC-DEV only:

| Variable | Value |
| --- | --- |
| `ARC_OIDC_ENABLED` | `1` |
| `ARC_OIDC_ISSUER` | Exact discovery issuer, including its trailing slash |
| `ARC_OIDC_CLIENT_ID` | Confidential provider's client ID |
| `ARC_OIDC_CLIENT_SECRET_FILE` | Readable secret file, normally `/state/oidc-client-secret` |
| `ARC_OIDC_BASE_URL` | HTTPS origin only, for example `https://arc-dev.example.com` |
| `ARC_OIDC_ALLOWED_USERS` | Comma-separated exact `preferred_username` values |
| `ARC_OIDC_ALLOWED_GROUPS` | Optional comma-separated group names; either allowlist can grant access |

At least one explicit allowlist is required. Keep `EDITOR_PASSWORD` configured.
Store the client secret as a file owned by container UID 65532 with mode 600.
Never commit credentials or place them in URLs. Do not share this file or the
development state volume with production or user-test.

Create a separate Authentik application/provider with authorization-code grant,
confidential client, RSA signing key (2048 bits or more), standard `openid`,
`email`, and `profile` scope mappings, and a strict redirect URI:

`https://arc-dev.example.com/auth/oidc/callback`

Restrict the Authentik application to the same intended user/group before the
first login. Keep the issuer in per-provider mode. Do not reuse Headplane's
provider or callback. Discovery and all protocol endpoints must use HTTPS on
the issuer's origin. ARC validates issuer, audience, signature, expiry, nonce,
authorized party, and the local allowlist, and uses PKCE S256. No token reaches
browser storage. Sessions are opaque, server-side, and expire after eight hours
or a server restart. Logout ends the ARC session, not other Authentik sessions.
Changing Authentik memberships does not revoke an already-issued ARC session;
restart ARC-DEV to revoke all local sessions immediately.

Put ARC-DEV behind an HTTPS proxy with a valid certificate, preserving its
private network access rules. Do not publish the development service openly.
Direct HTTP access to the old port can still use Basic recovery, but SSO cookies
are HTTPS-only and writes in OIDC mode must originate from the configured origin.

`/auth/login` offers SSO sign-in and administrator-password recovery.
`/auth/local` uses the existing Basic `admin` login. Basic recovery does not
depend on Authentik discovery. Browser Basic credentials can remain cached until
the browser session ends; ARC's SSO Sign out button only revokes the SSO cookie.

With OIDC enabled, ARC always reports and enforces action confirmation,
ignoring a historical `/state/password-required` value of `off`. Its API rejects
attempts to disable the requirement even with the correct password. SSO sessions
also need a same-origin CSRF token for every POST, independently of the password.
Missing/wrong passwords are tested against isolated provider mocks, never live
DNS/proxy records. Session expiry requires a fresh login.

Only allow administrators in the configured user/group allowlists. Being signed
in alone does not grant confirmation: ARC rechecks the allowlist on the fresh
identity token, requires the same issuer/subject and still-active ARC session,
and accepts a signed `auth_time` no earlier than confirmation start (five seconds
of clock tolerance). The provider is asked for `prompt=login` and `max_age=1`.
Providers that cannot supply fresh authentication evidence fail closed; use ARC
administrator password instead. No Authentik-specific endpoints are used.

The SSO option appears only for an active OIDC session. Basic recovery sessions
continue to use the local administrator password, even when OIDC is configured.
Confirmation uses a separate window; allow that window or use the password option.
It is bound to the exact endpoint and canonical request body, excluding only the
confirmation receipt and password. A successful receipt lasts 90 seconds and is
consumed once, before any write. Pending confirmation expires after ten minutes.
Account switching, changed payloads, expiry, logout and replay cannot authorize a
write. Existing service previews still enforce their own expiry and inventory
checks. Closing or failing the identity confirmation never submits the action.

Rollback: restore the backed-up development Compose recipe/image and recreate
only its `arc-dev` service. Leave the named settings volume intact. Disabling
`ARC_OIDC_ENABLED` restores the existing Basic-only behavior; the separate
password-required setting then resumes its prior behavior. Never run a shared
stack upgrade or change the image used by production/user-test for this feature.

Validation: `python tests/check_oidc.py`, `python tests/check_service_http.py`,
`python tests/check_guided_safety.py`, and the existing connection/provider tests.

