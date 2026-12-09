# ARC — Address & Record Console

Development candidate: **1.16.0-dev.1**. See [DEV-TEST-INSTANCES.md](DEV-TEST-INSTANCES.md)
for the advanced development and first-run user-test deployments. The public beta
installation instructions below remain pinned to the released 1.15.0 version.

**Beta 1.15.0** · internal DNS, public DNS, dynamic DNS and proxy management.

## Alternative integrations — beta disclosure

AdGuard Home, Caddy and deSEC adapters are experimental and **have not yet been
tested against live installations**. Automated fixtures and isolated HTTP tests
are not live compatibility certification. Beta feedback, including successful
setups and reproducible failures, is encouraged. See [BETA-FEEDBACK.md](BETA-FEEDBACK.md).
Other providers shown as planned do not have connection adapters yet.

## Install with Docker Compose

1. Clone `https://github.com/SysAdDad/ARC.git` and check out `v1.15.0-beta.1`.
2. Copy `.env.production.example` to `.env` and choose a strong `ARC_ADMIN_PASSWORD`.
3. Choose `ARC_BIND_IP` and an unused `ARC_PORT` (default `8008`).
4. Keep `ARC_TEST_ENABLE_WRITES=0` for initial setup and inspection.
5. For production use `docker compose -f compose.production.yaml up -d --build`.
6. Open `http://HOST:PORT/`; sign in as `admin` with your chosen password.

For Arcane use `compose.arcane.yaml`. Its short build definition downloads the
public source at the pinned `v1.15.0-beta.1` release tag and uses its Dockerfile;
application code is not embedded in the Compose file. The Docker host needs
outbound access to GitHub and the base-image/package registries for the build.
Set `ARC_ADMIN_PASSWORD` in the project's environment before starting it.

This recipe follows a published release, not the private development branch.
For a development checkout use `compose.yaml` beside the full repository source.
The renderer `python3 scripts/render_arcane_compose.py` reproduces the compact
recipe; update its source reference only after that public release tag exists.
No prebuilt image is promised. No provider credentials or runtime state are shipped.
The container, volume and network retain TEST names for isolated evaluation.

## Container manager choices

Arcane is the default. Portainer, Dockge and plain Docker Compose are documented
alternatives, independent of the DNS/proxy choices. Service setup lists requirements
for each. See [DEPLOYMENT-OPTIONS.md](DEPLOYMENT-OPTIONS.md). Alternative deployment
paths are guidance-only and have not been live-tested for this beta.

## Choose and connect services

Service setup offers independent internal DNS, public DNS, reverse proxy and DDNS
choices. Any role can be skipped; multiple connections may coexist. A selection is
not a migration or a successful connection. ARC connects existing services; it does
not deploy them. Defaults remain Pi-hole, Cloudflare, NPM and qdm12 DDNS Updater.

Use Settings for the existing Pi-hole/Cloudflare/NPM connection workflows. In
Service setup, experimental adapters provide read testing, redacted connection
metadata, inventory filtering and expiring preview/commit operations. A read test
does not prove write permissions. Planned integrations show requirements only.
Read [PROVIDER-STRATEGY.md](PROVIDER-STRATEGY.md) for alternatives and compatibility.

AdGuard supports A/AAAA/CNAME rewrites. deSEC initially supports A/AAAA/CNAME/MX/TXT
value changes while preserving sibling values and existing set TTL. New set TTL
range is 3600–86400; large zones requiring pagination fail closed. Caddy initially
supports public HTTP-upstream route creation and deletion of ARC-created routes,
with ETag checks. Private-access policy, HTTPS upstream transport and direct
certificate issuance are not enabled in that adapter. Existing Caddy TLS policy
applies; ARC does not claim certificate readiness.

AdGuard/deSEC edits retain the hostname. Alternative-provider CSV import,
cross-provider bulk sync and automatic alternative DDNS enrollment are pending.
The existing ARC DDNS enrollment helper remains Cloudflare-specific, even when the
DDNS client itself supports other authoritative providers. Never infer public
access from a DNS record alone. No automatic internal DNS synchronization is enabled.

## Protected namespaces and credentials

Before enabling writes set `ARC_PROTECTED_DOMAINS`, including current/legacy AD
namespaces as appropriate (example: `ad.example.test`). `ARC_PROTECTED_NAMES` can
protect individual hostnames. Configure equivalent namespace protection in the
separately installed DDNS helper. Do not include private names in public zones.

Secrets belong in private settings, never Git. Alternative connection credentials
are stored in `/state/providers.json` with owner-only file permissions; secure the
persistent volume and backups. Blank credentials retain saved values only for an
unchanged endpoint/identity. Disconnecting preserves records/routes on providers.
Admin confirmation is required for credential changes. Provider writes additionally
require the explicit write flag and existing per-change password policy.

## Validate

Run each `tests/check_*.py` with Python 3.13. They cover connection behavior, sample
CRUD, read-only/auth checks, provider fixtures, mixed choices, one-use previews,
credential redaction, namespace safeguards, sibling preservation and ownership.
They do not modify live providers. `integration/TEST` contains an optional isolated
AdGuard/Caddy lab definition; it has not been deployed or Docker-build validated.

The provider adapters have exact limits documented in PROVIDER-STRATEGY.md.
AdGuard/deSEC re-read before writing but do not claim atomic provider-side concurrency
control. Caddy uses ETag/If-Match. No automatic blind retry follows an uncertain write.

## Historical snapshots

See [HISTORY.md](HISTORY.md) for the development change trail and historical
downloads. Historical snapshots are not recommended installations.

## Beta scope and feedback

Keep ARC on a trusted network or behind HTTPS; do not expose its HTTP listener
directly to the internet. OIDC, a complete first-run wizard and stable-release
certification remain pending. See EVALUATION.md and RELEASE-NOTES.md for findings
and test limits. Report sanitized beta feedback at https://github.com/SysAdDad/ARC/issues.
Source visibility alone does not grant an open-source license; no software license
has yet been selected for this repository.

Development: https://github.com/SysAdDad/ARC-DEV (private).
Production beta releases: https://github.com/SysAdDad/ARC.

## Production port default

Production uses `compose.production.yaml` with `ARC_PORT=8008` and
`.env.production.example`. The application remains pinned to public 1.15.0.
The root `compose.yaml` and `compose.dev.yaml` in this private branch remain
**development recipes on 18092**; `compose.user-test.yaml` stays on **18095**.
A test instance is not a separate repository. Changing a port does not require
replacing settings storage. Older release archives retain their original defaults.

## Configuration imports and connection results

In **Settings → Configuration → Import file**, choose the filename matching your file:

- `cloudflare-configuration.csv`: Cloudflare domains and Zone IDs; token entered separately.
- `pi-hole-configuration.csv`: Pi-hole names and URLs; app passwords entered separately.
- `nginx-proxy-manager-configuration.csv`: NPM management URL; service-account credentials entered separately.
- `cloudflare-zones.json`: domain-to-Zone-ID mapping; format validation stages it for Test and save.
- `ddns-connection.json`: `status_url` and optional `enrollment_host`. Reads the existing updater inventory; does not import or replace its `config.json`.
- `dns-import.csv`: DNS-record additions/updates, reviewed before commit.

A green check means the stated test/preview passed; a red X includes a short failure reason. Test-only does not save. Test and save preserves the previous settings if access verification fails. Provider tests verify read access, not permission to perform every write.

DDNS status access and SSH enrollment are separate. Importing DDNS connection JSON does not install keys or the restricted helper. Enrollment remains unavailable until the host helper, private key and trusted-host file are installed; status checks never change tracked entries. Keep private recovery files out of public repositories.

## Guided service creation (development preview)

After first-run setup, ARC opens **Add a service**. Choose local/direct access, a public web service through a proxy, a private proxy route, or a public DNS record. The navigation uses service roles: Local DNS, Public DNS, Dynamic DNS and Proxy routes. Configured services appear inside each role.

Local services resolve directly to their backend IPv4 address. Entering a backend URL extracts its protocol, hostname and port; the resulting access link includes the port. DNS itself does not store the port. Public web services use a selected reverse proxy, backend port, access policy and certificate dropdown. Optional local DNS for a proxy route points to its explicitly entered listener address, never automatically to its management address. Public DNS chooses a matching configured zone and accepts a public IP independently of the private backend IP.

One preview lists all destinations before a single administrator-confirmed apply. Exact existing records are reused. Conflicting records require manual review. Changes are checked again before the first write; previews expire after five minutes and are consumed before writes. A failed step stops subsequent steps and reports partial completion; ARC does not silently undo or retry remote operations. A local history records services created through the workflow.

Mix-and-match support includes Pi-hole or experimental AdGuard Home for local DNS, Cloudflare or experimental deSEC for public DNS, and NPM or the experimental Caddy adapter for proxy routes. NPM certificates must already exist and cover the hostname; issuance remains available in its advanced Proxy routes screen. Caddy uses its existing TLS policy, and its initial adapter supports public routes with HTTP backends only. DDNS enrollment remains limited to the configured Cloudflare A-record helper. Alternative adapters still need real-service beta validation. No router, firewall or container deployment is changed.

In read-only deployments, Add a service and its preview remain visible. Applying changes requires the instance's existing write-access setting. Production and user-test are not updated by development workflow changes.

## Instance identification

Set `ARC_ENVIRONMENT=DEV` or `ARC_ENVIRONMENT=TEST` to show a designation immediately to the right of the “by SysAdDad” logo. Other values, including an unset value, show no designation. Dev and user-test Compose recipes select their own designation. The approved logo artwork is unchanged.


## Dynamic DNS tracking setup

Status monitoring and automatic record tracking are separate. In the service wizard, expand **Set up Dynamic DNS** (or **Dynamic DNS status connected — tracking setup needed**).

1. Enter the existing DDNS Updater status URL and test it. A green status result means ARC can read the updater; it does not prove tracking is installed.
2. Install this repository's `ddns-enroll.py` on the updater host as a root-owned, non-writable-by-others executable. Review its `CONFIG` path and `RESTART` command for your installation before enabling it. The helper expects qdm12 DDNS Updater configuration and preserves unrelated records.
3. Create a dedicated, unencrypted SSH key for ARC. Restrict the corresponding authorized key on the updater to the helper command, disable forwarding and PTY access, and restrict the source to ARC's Docker host. For a root-owned helper at `/usr/local/sbin/arc-ddns-enroll.py`, the authorized-key options are `from="ARC_DOCKER_HOST_IP",restrict,command="/usr/bin/python3 /usr/local/sbin/arc-ddns-enroll.py"`. Append only the dedicated public key. Do not use a general-purpose root/administrator key.
4. Verify the updater's SSH host-key fingerprint through its trusted console. Save its matching known_hosts entry; do not blindly trust a network-scanned fingerprint.
5. Enter `user@updater-host` in ARC and select the dedicated private-key and trusted-host files. **Test status and validate files** checks their format and host match without installing them. **Save DDNS connection** installs them with private permissions after administrator password confirmation. Blank file inputs preserve installed credentials. ARC does not install the remote helper or grant SSH permissions for you.
6. Select **Keep this A record updated through Dynamic DNS** for the intended Cloudflare A record. Review and apply. ARC confirms enrollment against updater status, allowing time for the updater to restart. Verify the updater reports the record up to date. A real public-IP change is not forced during setup.

The connection screen distinguishes status-only access from installed tracking credentials. Credential installation does not claim a successful SSH enrollment; that is checked when enrolling a hostname. Keys are never exported in templates or audit logs. Only Cloudflare A-record enrollment is currently implemented in the guided workflow.

## Guided workflow and administration paths

The default workspace is a step-by-step service wizard. **Advanced view** reveals the separate inventories, imports and provider tools; the user's view preference is saved in that browser. Connection settings remain available in either view. A direct link to an advanced inventory explicitly opens Advanced view.

For NPM, select **Block administration paths on this proxy route** and enter paths such as `/admin`, one per line. Exact paths and their subpaths are blocked, while direct backend access remains unchanged. ARC supplies validated Nginx rules and can prepare a **disabled** proxy route after administrator confirmation. No DNS is published by this preparation step.

An NPM administrator must paste the rules into that host's **Settings → Custom Nginx Configuration**, save it, and enable the route. ARC keeps its normal NPM service account non-admin. Return to the wizard and preview: ARC verifies the expected rules and enabled/healthy route before permitting DNS publication, then rechecks immediately before applying. Existing custom rules or custom locations require administrator review and are never overwritten automatically. Other reverse-proxy providers do not yet support guided path protection.

Administrator password confirmation is enabled by default and remains required on the development deployment. Connection credential changes and disabled-route preparation always require it. This workflow never enables scheduled Pi-hole synchronization.

DDNS tracking is preselected by default for eligible public Cloudflare A records once the restricted helper is configured. The administrator can disable this default, and each service can opt out individually. Existing saved off preferences are preserved; selecting “Use DDNS address” only fills the address and does not silently clear the tracking choice.
