# Independent provider support and onboarding

Research checked December 7, 2026, against the official sources linked below.
Default selections are Pi-hole, Cloudflare, NPM and qdm12 DDNS Updater. Each role
is optional and independently selectable. Multiple connections per role are valid.
Choosing an alternative must not reset, migrate or delete another service.
Connect existing services first; this scope does not deploy servers.

## Candidate matrix

### Internal DNS

- **Pi-hole v6** — existing. Local A records; independent instances; manual sync. Required: Management URL, Instance display name, Application password. [Official documentation](https://docs.pi-hole.net/api/).
- **AdGuard Home** — experimental. DNS rewrites: A, AAAA and CNAME. Not an authoritative MX/TXT zone server. Required: Management URL, Instance display name, Username, Password. [Official documentation](https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml).
- **Technitium DNS Server** — planned. Strong next choice for broader authoritative record types. Version-aware bearer-token authentication. Required: Management URL, Instance display name, Restricted API token, Existing zone names. [Official documentation](https://github.com/TechnitiumSoftware/DnsServer/blob/master/APIDOCS.md).

### Public authoritative DNS

- **Cloudflare** — existing. Cloudflare proxy setting is provider-specific; it does not transfer to other DNS hosts. Required: Scoped DNS API token, Domain-to-Zone-ID mapping. [Official documentation](https://developers.cloudflare.com/api/resources/dns/).
- **deSEC** — experimental. A, AAAA, CNAME, MX and TXT values; record-set siblings preserved. No CDN proxy switch. Required: Scoped API token, Existing domain names. [Official documentation](https://desec.readthedocs.io/en/latest/dns/rrsets.html).
- **Porkbun DNS** — planned. DNS-hosting capability must be enabled for each selected domain. Required: API key, Secret API key, Existing domain names, Domain API access enabled. [Official documentation](https://porkbun.com/api/json/v3/documentation).
- **Amazon Route 53** — planned. Prefer workload roles over long-lived keys. Public zones must be distinguished from private zones. Required: IAM role or scoped credentials, Public Hosted Zone IDs, AWS partition/endpoint context. [Official documentation](https://docs.aws.amazon.com/Route53/latest/APIReference/Welcome.html).

### Reverse proxy

- **Nginx Proxy Manager** — existing. Existing ARC routes, portal-specific access lists and certificate workflow. Required: Management URL, Non-owner service-account email, Service-account password. [Official documentation](https://nginxproxymanager.com/guide/).
- **Caddy** — experimental. Initial adapter: HTTP-upstream public host routes; only ARC-created routes can be deleted. ETag guards configuration changes. Certificates follow existing Caddy policy. Required: Private admin API URL, Existing HTTP server ID, Management authentication if configured. [Official documentation](https://caddyserver.com/docs/api).
- **Zoraxy** — planned. Closest web-manager alternative to NPM. Verify API/auth behavior before enabling ARC writes. Required: Management URL, Version, Supported management authentication. [Official documentation](https://github.com/tobychui/zoraxy).
- **Traefik** — planned. API inventory is read-only. Route writes need a controlled configuration-provider workflow, not dashboard API writes. Required: Authenticated dashboard API URL, Configuration source: file/Git/Docker, Certificate resolver name, EntryPoint names. [Official documentation](https://doc.traefik.io/traefik/reference/install-configuration/api-dashboard/).

### Dynamic DNS client

- **DDNS Updater (qdm12)** — existing. Upstream supports multiple DNS providers. Existing ARC automatic enrollment helper currently handles Cloudflare only. Required: Status URL, Restricted enrollment helper connection, DNS provider credentials in updater. [Official documentation](https://github.com/qdm12/ddns-updater).
- **ddclient** — planned. Config-driven client; use reviewed atomic file changes and a restricted helper, not web scraping. Required: Installed version, Existing config path, Restricted configuration helper, Provider/protocol and credential reference. [Official documentation](https://ddclient.net/).
- **DDNS-GO** — planned. Web UI and multiple providers; stable config/API integration must be verified before automatic enrollment. Required: Management URL, Version, Supported management authentication, DNS provider and credential reference. [Official documentation](https://github.com/jeessy2/ddns-go/blob/master/README_EN.md).

## Onboarding behavior

1. Ask what the user wants to manage: internal DNS, public DNS, proxy routes, dynamic DNS.
   All four remain independently selectable. Skip is valid; one internal DNS instance is enough.
2. Offer the existing defaults, the alternatives, and a clear delivery status.
3. Ask only for that provider's required fields. Mask credentials; never export secrets.
   A provider choice is not itself a successful connection or permission verification.
4. Read-only test before saving; report authentication, reachability and discovered scope.
   A read test does not prove write permissions. Certificate and route-access policies
   must come from the selected proxy, not copied from an NPM installation.
5. Show a compatibility review for the requested workflow. Preserve service-specific
   features instead of pretending all products have identical capabilities.
6. On any mutation: preview precise changes, confirm administrator password, apply only
   selected changes, verify the result, log the outcome. No automatic internal DNS sync.

## Compatibility rules

- Internal-only setup requires no public DNS, reverse proxy or DDNS client.
- Public DNS is authoritative hosting, not a choice of recursive resolver (1.1.1.1 etc.).
- AdGuard rewrites are not authoritative MX/TXT records. Mail/TXT changes target a capable provider.
- Public DNS does not establish public reachability. Proxy route access and firewall/NAT are separate.
- Cloudflare's proxy flag and NPM access lists are not universal options.
- deSEC DNS with qdm12 is natively possible, but ARC's existing enrollment helper is
  Cloudflare-specific. Mark automatic enrollment unavailable until a deSEC helper adapter is tested.
- Traefik dashboard API is GET-only. Never claim writes work through it.
- Caddy config writes require ETag/If-Match, a protected management endpoint and a known
  server. Initial route creation is public HTTP-upstream only; private access policy,
  verified HTTPS upstream transport and direct certificate issuance are not implemented.
- New Caddy routes must not silently collide with wildcard/catch-all routing. Existing
  non-ARC routes remain unmanaged. DNS and route changes are separate previews.
- Never silently copy private upstream addresses to public DNS; use an explicitly chosen
  public address for an A/AAAA publication. No wildcard records or AD namespace mutations.

## Delivery and validation

The three selected first adapters (AdGuard Home, Caddy and deSEC) are experimental.
Contract fixtures and isolated HTTP checks are necessary, but they do not prove
compatibility with every real installed version. Real-service sandbox validation
is required before promoting them to the same support status as established adapters.
Do not publish a provider as fully supported based on a dropdown or a successful ping.

Implementation order: registry/capabilities; typed connection validation; read-only
inventory; explicit preview/commit; compatibility UI; sandbox write/recovery matrix.
Broader provider alternatives stay visibly planned until their adapters pass this path.

## Initial adapter limits

AdGuard/deSEC edits change an existing value at the same name; renaming across names
is not enabled in these adapters. deSEC record types initially editable are A, AAAA,
CNAME, MX and TXT. New TTL range is 3600–86400; existing set TTL is preserved. Large
zones requiring pagination currently fail closed rather than showing a partial inventory.
Caddy route creation/deletion uses provider-side ETag/If-Match. The AdGuard and deSEC
adapters re-read immediately before mutation but do not claim server-side atomic
compare-and-swap: concurrent external writers still require separate integration testing.
Alternative connection inventories live in the experimental connection workspace
initially; cross-provider bulk operations and automatic DDNS enrollment are not enabled.

## Real-service validation status

The user does not currently run the selected alternative services. The review
server is a sample environment; credentials and real provider access are disabled
there. An isolated TEST Compose lab for AdGuard and Caddy is prepared under
integration/TEST but has not been deployed. deSEC needs a real delegated test zone.
Do not advertise these experimental adapters as live-certified or production-ready.

Public disclosure: the Service setup page and each experimental provider detail explicitly state that live-installation testing is pending. Feedback instructions are in BETA-FEEDBACK.md. Planned integrations remain disabled.
