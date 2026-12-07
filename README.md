# ARC — Address Record Center

Public beta candidate **Beta 1.12.2**. A self-hosted interface for Pi-hole local
DNS, Cloudflare DNS, DDNS Updater and Nginx Proxy Manager.

This repository contains the Advanced interface. The guided setup
wizard remains planned. A-record workflows are the current focus; CSV record
imports support A records only. This is a beta, not a production-ready release.

## Run the test application

1. Clone `https://github.com/SysAdDad/ARC.git` and check out `v1.12.2-beta.1` once the release is published.
2. Copy `.env.example` to `.env` and choose `ARC_ADMIN_PASSWORD`.
3. Set `ARC_TEST_BIND_IP` to the Docker host address (or `127.0.0.1` for local access),
   and choose an unused `ARC_TEST_PORT` (default `18092`).
4. Keep `ARC_TEST_ENABLE_WRITES=0` for initial setup and inspection.
5. Run `docker compose up -d --build`.
6. Open `http://HOST:PORT/`. Sign in as `admin` with the chosen password.

The container, volume and network are named `ARC-TEST`, `ARC-TEST-settings` and
`ARC-TEST-network`. Settings persist in the dedicated volume. Credentials belong
in the private environment/settings, never in Git.

For Arcane, use `compose.arcane.yaml`, which embeds the build files so separate
workspace uploads are unnecessary. Configure the same environment variables in
Arcane before deploying. The inline file contains the same application sources
as this release; regenerate it with `python3 scripts/render_arcane_compose.py` when application files change.

## Connections

In Settings, configure any number of Pi-holes, including a single server. Each
has an editable display name, base URL and app password. Blank credential fields
retain saved credentials when the endpoint is unchanged. Removing a connection
does not remove records from the provider. Compare/sync appears with at least two
configured Pi-holes and requires an explicit source and destination.

Configure Cloudflare with an API token and a domain-to-Zone-ID mapping. Configure
NPM with the user's own non-admin service account; available access lists and
certificates are retrieved from that connected NPM portal. DDNS integration
requires its own connection configuration; Cloudflare DNS alone does not establish
public reachability or a proxy route.

CSV download links explain their columns on hover and keyboard focus. Always
review previews before committing provider changes. Automatic Pi-hole sync is
not configured. Enabling writes requires deliberately changing the environment
flag and redeploying; this test installation defaults to read-only.

## Validate

Run `python3 tests/check_connections.py`. These isolated checks cover connection
counts, renames, password retention, rollback, CSV aliases, synchronization targets
and NPM access-list isolation. They do not modify live providers.

## Protected internal namespaces

Before enabling writes, set `ARC_PROTECTED_DOMAINS` to a comma-separated list of
internal namespaces (including your AD domain), such as `ad.example.test`.
These namespaces are blocked from record mutation, publication and sync. Optional
`ARC_PROTECTED_NAMES` protects specific existing record names. The DDNS SSH helper
has its own environment: set the same protected domains on that host too.
No homelab addresses, domains, tokens or provider credentials are preconfigured.

## Beta scope and deployment

The beta is a source distribution built with Docker Compose; no prebuilt image is
promised. The guided first-run wizard and OIDC sign-in are not implemented. ARC
uses an administrator password. Keep it on a trusted network, or put it behind an
HTTPS reverse proxy; do not expose its HTTP listener directly to the internet.
The included Compose stack retains TEST names for isolated evaluation.
DDNS writes require separately installing and configuring `ddns-enroll.py` as a
restricted SSH command. Certificate issuance depends on working NPM validation;
this release does not establish reachability for you.

Development: https://github.com/SysAdDad/ARC-DEV (private). Production releases:
https://github.com/SysAdDad/ARC. User credentials and runtime state are not shipped.
