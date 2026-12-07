# ARC 1.14.0 final review — December 7, 2026

The provider expansion keeps service roles independent, preserves default choices,
and marks experimental versus planned integrations. Service setup is a separate
workspace; administrator settings retain existing workflows. Both the UI and docs
state that alternative integrations have not been live-tested and invite feedback.

Fixed in final review: normalize AdGuard CNAME values before duplicate comparison;
block deSEC edits to known DDNS-managed names, or when configured DDNS status is
unavailable. New assertions cover both cases. Credentials remain redacted, writes
disabled by default, and review tokens expire after five minutes and are one-use.

Validation includes all existing regressions, provider contract fixtures and isolated
HTTP guardrails; browser setup/compatibility flows and mobile layout; Python/JS syntax;
Compose parsing and byte-for-byte inline source parity. No live alternative-service
instances exist in the user's environment. No real provider writes, fresh Docker
build, certificate issuance or TEST lab deployment are claimed.

Recommended next: run the prepared isolated TEST lab; validate one provider at a
time, including timeout/recovery and restart persistence. deSEC needs a delegated
test zone. Then integrate validated adapters into the role-specific inventory pages,
add provider-aware CSV/bulk workflows, and implement guided first-run onboarding.
Keep experimental labels until live validation is recorded per provider/version.

The earlier visual and workflow evaluation follows for context.

---

# ARC 1.13.0 evaluation — December 7, 2026

## Aesthetic evaluation

The interface now has one visual system: indigo surfaces, cobalt primary actions,
violet selections, cyan focus accents and matching light/dark artwork. The header
supporting lines are readable beside the mark; the sidebar retains only the family
attribution. Navigation separates the different jobs and tables use consistent
selection, filtering and action patterns. Dense records remain horizontally
scrollable on phones; desktop is the best environment for bulk administration.

Fixed: intermediate-width header wrap overlapped the absolute sidebar. Header,
sidebar and content now share document flow, with mobile navigation below the header.
Fixed: disabled controls now retain readable text instead of fading completely.

## Branding evaluation

ARC assets come from approved ARC 2.0 in the current SysAdDad 2.13 master packet.
Both parent-wordmark placements were replaced, then the redundant sidebar logo
removed. Artwork geometry and gradient colors are preserved. Supporting outlines
were separated from the full lockup for the approved enlarged header arrangement.
Favicons retain the dedicated approved artwork for each size. UI typography is
system sans serif for records and controls; logo lettering uses vector outlines.

Key measured contrast pairs exceed 4.5:1: primary action 5.56:1; dark body 16.91:1;
dark secondary 9.62:1; light body 17.73:1; light secondary 6.88:1. These are selected
pairs, not a claim of comprehensive WCAG conformance.

## Functionality evaluation

Browser-tested in the isolated sample environment: record creation, hostname and
IP edit, text filtering, manual sync preview/commit, preserving a secondary-only
entry, grouped bulk editing/deletion, Cloudflare sample creation with DDNS
enrollment, stopping tracking and deleting the sample record. Test records cleaned
up. No console errors observed during these checks.

Fixed: demo rename looked up the new hostname as the original and incorrectly
reported a stale-record conflict. Original identity is now checked separately,
rename collisions rejected, and sample DDNS enrollment follows the new name.
Regression covers CRUD, stale edits, collisions and enrollment migration.
Fixed: Pi-hole bulk-edit help no longer describes unrelated DDNS behavior.

Existing isolated checks cover connection counts, credential retention, namespace
protection, authentication and disabled provider writes. UI tested at 390, 1100
and 1440 pixels; assets loaded and the narrow document had no horizontal overflow.

Not verified in this release: real provider write calls, NPM service-account
permissions against a fresh installation, certificate issuance/external validation,
and a fresh Docker build. Sample behavior does not prove provider behavior.

## Recommendations, in priority order

1. Keep the release labeled beta. Run a disposable provider integration matrix for
   Pi-hole, Cloudflare, DDNS and NPM, including failures and recovery, before a stable release.
2. Build guided onboarding next: connect one service, validate it, then offer optional
   DNS/DDNS/proxy steps. Preserve this workspace as Advanced view.
3. Add transaction summaries and per-service retry/recovery for partial failures.
   A single action spanning DNS, DDNS and NPM cannot currently promise atomic rollback.
4. Extend record-type support incrementally. A records are the supported edit/import
   focus; do not advertise universal CNAME/MX/TXT management yet.
5. Add OIDC and stronger account/session management before considering general
   internet exposure. Keep admin-password confirmation enabled for beta testing.
6. Add search/pagination for very large inventories; retain existing filters and bulk actions.
7. Choose an explicit software license before describing this as open source.
   Public source visibility alone does not grant downstream reuse rights.

No production DNS, Cloudflare, Authentik or AD configuration was changed by this evaluation.
