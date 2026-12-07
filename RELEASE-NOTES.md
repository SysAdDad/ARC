# ARC 1.15.0 Beta 1

Container manager choices independent of DNS/proxy services. Arcane remains the
default; Portainer, Dockge and Docker Compose have setup guidance. Alternative
deployment paths have not been live-tested. No manager API integration is claimed.

The Arcane recipe is compact and builds from this release tag; Base64 source
embedding has been removed. See DEPLOYMENT-OPTIONS.md.

## Alternative integrations — beta feedback welcome

**AdGuard Home, Caddy and deSEC are experimental and have not yet been tested
against live installations.** Automated tests use simulated provider responses
and isolated HTTP checks; they do not establish real-service compatibility.
Other alternatives marked planned cannot be connected yet.

Feedback on both successful setups and failures is encouraged. Include ARC and
provider versions, reproduction steps, expected/actual results, and sanitized logs.
Never include passwords, API tokens, cookies or private network details.
See BETA-FEEDBACK.md and report issues at https://github.com/SysAdDad/ARC/issues.

## Changes

- Choose internal DNS, public DNS, reverse proxy and DDNS independently, including skipped roles.
- Keep Pi-hole, Cloudflare, NPM and qdm12 DDNS Updater as the default choices.
- Add provider-specific requirements, status labels, official documentation and compatibility review.
- Add experimental AdGuard rewrite, deSEC record-value and Caddy route adapters, with separate connections and inventories.
- Preview exact changes before explicit commit; preserve read-only defaults, admin confirmation and protected namespaces.
- Preserve deSEC record-set sibling values; use Caddy ETag checks and restrict deletion to ARC-created routes.
- Reject equivalent duplicate AdGuard CNAMEs and deSEC edits that conflict with existing DDNS tracking.
- Prepare a disposable TEST lab for AdGuard/Caddy; it has not been deployed.

## Validation and limits

Connection, sample CRUD, provider-contract and authenticated HTTP guardrail tests
passed. Checks include mixed-role choices, stale/replayed preview rejection,
credential redaction, read-only write rejection, namespace protection, record-set
preservation, Caddy ownership/ETag and DDNS conflicts. Browser-reviewed setup choices,
conditional fields, planned-provider gates, beta disclosure and mobile layout.
Python/JavaScript syntax and normal/inline Compose source parity were checked.

No fresh Docker build, live alternative-provider writes, real certificate issuance
or TEST lab deployment is claimed. Caddy initially supports HTTP-upstream public
routes; existing Caddy TLS policy applies, but certificate readiness is not verified.
AdGuard/deSEC edit existing values at the same hostname; cross-provider bulk sync,
new-provider CSV import and automatic alternative DDNS enrollment remain pending.
AdGuard/deSEC re-read data before writes but do not guarantee provider-side atomic
compare-and-swap against concurrent external writers. Large deSEC zones requiring
pagination fail closed. See PROVIDER-STRATEGY.md for exact scope.

## Installation

Use the source archive and README.md. Provider writes are disabled by default.
No secrets or runtime state are included. Keep ARC on a trusted network or behind
HTTPS. Existing TEST resource names are preserved. This remains a beta; guided
first-run onboarding, OIDC and stable-release certification are not complete.
