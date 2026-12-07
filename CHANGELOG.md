## 1.16.0 — Configuration imports and connection feedback

- Name import choices and template downloads after the expected files.
- Import, test and save DDNS status connections; read existing updater entries without replacing updater configuration.
- Show green checks/red Xs with readable connection names, failure explanations and explicit test-only/save outcomes.
- Keep DDNS status access separate from restricted-helper enrollment readiness.

# Changelog

## Production deployment defaults

- Default the production host listener to 8008; retain internal port 8090.
- Add ARC_PORT/ARC_BIND_IP with compatibility for legacy environment names.
- Add a fresh-production recipe using separate ARC resource names and pinned 1.15.0 application source.
- Keep development on 18092 and user testing on 18095. Existing release assets remain unchanged.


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
