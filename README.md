# ARC — Address & Record Console

**1.20.0-dev.4 · beta candidate**

Manage internal DNS, public DNS, dynamic DNS tracking, and reverse proxy routes from a guided workspace. Advanced inventory views remain available.

## Install

1. Clone this repository and enter its directory.
2. Copy `.env.production.example` to `.env` and set your own `ARC_ADMIN_PASSWORD`.
3. Choose `ARC_BIND_IP`: loopback is the default; use your Docker host's LAN address for trusted network access.
4. Run `docker compose up -d --build`.
5. Open `http://YOUR_DOCKER_HOST:8008` and sign in with username `admin` and your configured password.
6. Follow the setup wizard to connect the services you already run. Test each connection before saving it.

Arcane Git Sync must synchronize the complete source tree, including Dockerfile and application files. Use `compose.arcane.yaml`. See [deployment options](DEPLOYMENT-OPTIONS.md) for other managers.

New installations include no saved connections, API tokens, DNS records, or customer-uploaded images. Live writes start disabled. Administrator password confirmation is required by default. Enable writes only after reviewing your connections. Updating an existing volume preserves its configuration and setup progress.

| Installation | Recipe | Default port |
|---|---|---|
| Production | compose.production.yaml (also compose.yaml) | 8008 |
| Development | compose.dev.yaml | 8006 |
| New-user test | compose.user-test.yaml | 8007 |

Dev and test use `.env.example`; set `ARC_TEST_PORT` to the desired port or leave it unset to use the recipe default. Use separate volumes for separate installations.

## Features

- Guided service creation with previews and explicit commits.
- Pi-hole local A/AAAA and CNAME records, comparisons, and manually selected synchronization.
- Public DNS record types supported by the selected provider, including A, AAAA, CNAME, MX, and TXT.
- Optional DDNS enrollment, reverse proxy routes, certificate selection, and supported administration-path restrictions.
- Service health dashboard separated from DNS-only records, optional SMTP alerts, and custom branding and icons.
- Local administrator login and optional [OIDC SSO](docs/SSO.md).

DNS records alone do not make a backend reachable. Routing, firewall rules, certificates, and service availability remain relevant. ARC does not automatically synchronize your internal DNS servers or publish private hostnames.

## Providers and beta status

Defaults are Pi-hole, Cloudflare, Nginx Proxy Manager, DDNS Updater, and Arcane. You can choose compatible providers independently; ARC connects to services you already run.

**AdGuard Home, Caddy, and deSEC adapters are experimental and have not been validated against real deployments.** Automated adapter checks are not a substitute for live-service testing. Feedback is encouraged through [GitHub issues](https://github.com/SysAdDad/ARC/issues). See [provider strategy](PROVIDER-STRATEGY.md) and [beta feedback](BETA-FEEDBACK.md).

For resources, see [resource requirements](RESOURCE-REQUIREMENTS.md). For candidate changes, see [release notes](RELEASE-NOTES.md).
