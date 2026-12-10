## 1.20.0-dev.1 — DNS records and dashboard classification

- Explicit provider-capability DNS record creation/edit/deletion, including local CNAME and IPv6.
- Cloudflare 21 types and documented editable deSEC types, with typed validation and exact previews.
- Services / DNS-only / All dashboard views; DNS-only records skip web and certificate probes.
- Mandatory password, stale-state checks, provider read-back, alias-conflict/loop protection and preserved independent records.

## 1.19.0-dev.1 — service dashboard and optional monitoring

- Separate service dashboard, read-only scheduled health checks, private-network yellow states, and provider editor links.
- Per-service pause/alert preferences; encrypted SMTP failure/recovery alerts with mandatory password confirmation.
- Customer branding and service icons via upload or direct HTTPS import in persistent separate asset folders.
- Capture wizard backend details, preserve existing provider-specific controls, and expose cycle resource measurements.
- Dev-only deployment; production/test remain on their existing release.

## 1.17.1-dev.1 — Instance identification

- Show DEV beside the SysAdDad endorsement on the development instance.
- Backport a TEST designation to the existing user-test build without changing its setup workflow.
- Keep production unmarked and preserve all logo artwork.

## 1.17.0-dev.2 — Guided service creation

- Land on Add a service after setup, with purpose-specific backend, DNS, proxy and certificate fields.
- Coordinate selected DNS/proxy/DDNS entries through one reviewed, one-use plan.
- Use generic navigation labels and list configured services by role.
- Keep local services direct to their backend and show ports in access links.
- Recheck destination state, prevent duplicate creation, and report partial failures without automatic retries.

## 1.16.0 — Configuration imports and connection feedback

- Name import choices and template downloads after the expected files.
- Import, test and save DDNS status connections; read existing updater entries without replacing updater configuration.
- Show green checks/red Xs with readable connection names, failure explanations and explicit test-only/save outcomes.
- Keep DDNS status access separate from restricted-helper enrollment readiness.

# Changelog

## Production deployment defaults

- Set the separate production recipe to host port 8008, retaining internal port 8090.
- Preserve active development/test recipes at 18092 and 18095.
- Document public ARC/main versus private ARC-DEV/dev and the shared candidate used by user testing.


## 1.16.0 development candidate 1

- Add installation-local first-run guidance and saved setup progress.
- Separate advanced development and empty new-user test deployments.
- Keep all connection validation, provider write guards and production settings intact.


## 1.15.0 Beta 1 — container manager choices

- Keep Arcane as the default; add independent Portainer, Dockge and Docker Compose setup guidance with prerequisites.
- Separate hosting choices from DNS/proxy API connections; no manager credentials or Docker socket required in ARC.
- Add an image-only Portainer recipe and disclose untested alternative deployment paths.
- Retain compact release-pinned Arcane packaging.


## Packaging correction

- Replace embedded Base64 application sources in the Arcane recipe with a compact build from the published 1.14.0 Beta 1 Git tag.
- Preserve existing TEST resource names, storage and write safeguards.


## 1.14.0 Beta 1 — independent provider choices

- Add independent service roles and optional/skip onboarding with provider-specific requirements.
- Add experimental AdGuard Home, deSEC and Caddy connection/inventory/preview adapters.
- Preserve per-provider capability limits and disable planned integrations.
- Disclose that alternative integrations have not yet been tested against live installations; invite beta feedback.
- Reject equivalent duplicate AdGuard CNAMEs and public DNS changes that conflict with existing DDNS tracking.
- Test secret redaction, write guardrails, ownership, concurrent-change detection and mixed-provider choices.


## 1.13.0 — ARC 2.0 interface branding

- Apply the SysAdDad 2.13 spectrum and indigo surface system throughout light and dark themes.
- Replace both legacy SysAdDad placements with current approved wordmark artwork.
- Standardize navigation, primary actions, fields, dialogs, tables, status and focus states.
- Fix wrapped-header/sidebar overlap at intermediate screen widths.
- Fix sample-record rename conflict and migrate sample DDNS tracking correctly.
- Clarify bulk-edit scope and use configured Pi-hole names in results.
- Preserve provider behavior, record actions, and write safeguards.


## Beta 1.12.2

- Fix Arcane inline Docker builds failing on long embedded logo lines.
- Add a reproducible Compose renderer and verify exact decoding of bundled source files.

## Beta 1.12.1 — first public beta candidate

- Remove environment-specific addresses and DNS defaults from the distribution.
- Make protected internal namespaces and hostnames configurable.
- Include installation, beta limitations, and source-release instructions.

## Beta 1.12.0

- SysAdDad application-family header with standardized icon, wordmark, subtitle and endorsement sizes.
- Close-set ARC lettering with MYM lavender accent.
- Dark, Light and System themes with a saved browser preference.
- Responsive navigation, workspace descriptions, forms, tables and dialogs.
- Shared application header specification in APP-BRAND-STANDARD.md.

## Beta 1.11.0

- Configurable number of Pi-hole connections with generic editable names.
- Stable connection identities preserve settings when display names change.
- Explicit comparison source and destination; hide comparison with fewer than two servers.
- CSV template help available on hover and keyboard focus.
- NPM options sourced from the configured user's portal, with source information.
- Connection and NPM setup available while provider writes remain disabled.

Verified in the isolated ARC-TEST deployment with provider writes disabled.
