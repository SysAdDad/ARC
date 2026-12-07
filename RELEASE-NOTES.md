# ARC 1.13.0 Beta 1

ARC 2.0 branding throughout Address & Record Console, using the approved
SysAdDad 2.13 palette and current parent wordmark.

- New ARC symbol/lettering, readable supporting lines and current “by SysAdDad” endorsement.
- Coordinated dark/light/system themes, cobalt actions, indigo surfaces and accessible focus states.
- Cleaner sidebar with one family attribution; responsive header no longer overlaps navigation.
- Sample environment rename fix, DDNS tracking migration and clearer bulk-edit scope.
- Pi-hole v6 local A-record workflows, separate Cloudflare inventory, optional DDNS and NPM integration.

## Validation

Browser walkthrough: sample create, hostname/IP rename, filter, manual sync preview
and commit, secondary-only entry preservation, grouped bulk edit/delete, Cloudflare
sample enrollment, stop tracking and cleanup. No browser console errors observed.
Reviewed phone (390px), intermediate desktop (1100px), desktop (1440px), and both themes.
Connection, sample mutation and authenticated read-only smoke checks passed;
JavaScript syntax and Compose embedded-source parity checked.

Live provider writes, NPM certificate issuance and a fresh Docker build of this
version are not claimed as tested. The preceding 1.12.2 inline build was deployed
successfully; this version uses the same build renderer. See EVALUATION.md.

## Install and limits

Use the source ZIP and Docker Compose instructions in README.md. Provider writes
default to disabled. No credentials, runtime state or prebuilt image are shipped.
Configure protected namespaces before enabling writes. TEST resource names remain
for isolated installations. Keep ARC on a trusted network or behind HTTPS.

This is an Advanced-interface beta. Guided onboarding, OIDC, comprehensive
non-A-record editing/import and cross-service atomic rollback remain future work.
