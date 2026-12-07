# ARC — Address & Record Console

**Beta 1.15.0** · internal DNS, public DNS, dynamic DNS and proxy management.

## Alternative integrations — beta disclosure

AdGuard Home, Caddy and deSEC adapters are experimental and **have not yet been
tested against live installations**. Automated fixtures and isolated HTTP tests
are not live compatibility certification. Beta feedback, including successful
setups and reproducible failures, is encouraged. See [BETA-FEEDBACK.md](BETA-FEEDBACK.md).
Other providers shown as planned do not have connection adapters yet.

## Install with Docker Compose

1. Clone the `main` branch of `https://github.com/SysAdDad/ARC.git` for the current deployment recipes. The production recipe pins the application source to `v1.15.0-beta.1`.
2. Copy `.env.example` to `.env` and choose a strong `ARC_ADMIN_PASSWORD`.
3. Choose `ARC_BIND_IP` and an unused `ARC_PORT` (default `8008`).
4. Keep `ARC_ENABLE_WRITES=0` for initial setup and inspection.
5. For a fresh production instance run `docker compose -f compose.production.yaml up -d --build`.
6. Open `http://HOST:PORT/`; sign in as `admin` with your chosen password.

For a fresh production Arcane project use `compose.production.yaml` (container `ARC`, volume `ARC-settings`). For existing installations keep the recipe and volume names you already use; `compose.arcane.yaml` remains available with its legacy TEST resource names. Its short build definition downloads the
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

## Port settings and repository roles

New production deployments default to **8008** on the host; ARC still listens on
**8090 inside the container**. Set `ARC_PORT` to remap the host port. Set
`ARC_BIND_IP` to the host address you intend to publish. The recipes accept the
older `ARC_TEST_PORT`, `ARC_TEST_BIND_IP` and `ARC_TEST_ENABLE_WRITES` variables
when their newer equivalents are not set; an explicit `ARC_PORT` takes priority.
Existing explicit port choices are not automatically changed.

`SysAdDad/ARC` is the public production repository (`main`; application releases
are tagged). `SysAdDad/ARC-DEV` is private development (`dev`). Development uses
port **18092** and fresh-user testing uses **18095**, with separate Compose recipes
and volumes. Test is an instance of a development candidate, not a third GitHub
repository. Those ports are not changed by the production default.

Previously published release ZIPs and tags retain their original recipes. Use
the current repository recipes for the new default, or explicitly remap an older
recipe's host port. Do not replace an existing settings volume while changing ports.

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
