# ARC 1.12.1 Beta 1

First public beta of Address Record Center by SysAdDad.

- Pi-hole v6 local A-record inventory, editing, bulk actions and manual comparison/sync.
- Separate Cloudflare inventory, A-record publishing and CSV A-record import preview.
- Optional DDNS enrollment and Nginx Proxy Manager routes/certificate workflows.
- Configurable Pi-hole count and names; NPM access lists from the connected portal.
- MYM-family branding, responsive navigation and Dark/Light/System themes.
- Administrator-password confirmations, with provider writes disabled by default.

Install from the source archive using the README and Docker Compose. No provider
credentials, runtime data or prebuilt container image are included. Configure
protected internal namespaces before enabling writes. This is a beta for trusted
networks: the setup wizard and OIDC are pending, and certificate issuance requires
working external validation. It is not a declaration of production readiness.

Validation: isolated connection regressions, Python/JavaScript syntax, Compose
parsing, and authenticated read-only HTTP smoke checks. Live provider write tests
and a fresh Docker build were not run for this public candidate.
