# ARC historical development archive

Published retrospectively on December 7, 2026. These are sanitized, recoverable
**development snapshots**, not newly certified releases or untouched originals.
The source/archive version labels establish the sequence; no original public
release dates are asserted. Missing versions were not reconstructed.

Use the latest beta from [ARC releases](https://github.com/SysAdDad/ARC/releases)
for new testing. Do not use this collection to downgrade an existing installation.

## Recovered change trail

Descriptions below are based on recovered source comparisons, not an assertion
that every historical feature was complete or reliable.

| Version | Recovered changes | Sanitized download |
| --- | --- | --- |
| 0.1.0 | Recovered initial portal and provider inventory/change workflows. Original archive was labeled 0.1. | [arc-0.1.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.1.0-historical-sanitized.zip) |
| 0.2.0 | Recovered version-marked UI iteration; no new named application functions identified. | [arc-0.2.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.2.0-historical-sanitized.zip) |
| 0.3.0 | Configuration template and cross-service preview UI. | [arc-0.3.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.3.0-historical-sanitized.zip) |
| 0.4.0 | Connection setup, testing and saved connection settings. | [arc-0.4.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.4.0-historical-sanitized.zip) |
| 0.5.0 | Recovered UI refinement; no new named application functions identified. | [arc-0.5.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.5.0-historical-sanitized.zip) |
| 0.6.0 | DDNS address lookup. | [arc-0.6.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.6.0-historical-sanitized.zip) |
| 0.7.0 | DDNS status reporting. | [arc-0.7.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.7.0-historical-sanitized.zip) |
| 0.8.0 | Cloudflare record enrollment in DDNS tracking. | [arc-0.8.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.8.0-historical-sanitized.zip) |
| 0.9.0 | Record/tracking removal and NPM API connection work. | [arc-0.9.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-0.9.0-historical-sanitized.zip) |
| 1.6.0 | Pi-hole CRUD/rename/sync, bulk-edit UI, proxy/account and certificate workflows. | [arc-1.6.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-1.6.0-historical-sanitized.zip) |
| 1.10.2 | Audit/activity, record checks, import handling and expanded NPM options. | [arc-1.10.2-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-1.10.2-historical-sanitized.zip) |
| 1.11.0 | Configurable Pi-hole instance count and editable display names. | [arc-1.11.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-1.11.0-historical-sanitized.zip) |
| 1.12.0 | Theme controls and application-family branding documentation. | [arc-1.12.0-historical-sanitized.zip](https://github.com/SysAdDad/ARC/releases/download/history-pre-1.12.1/arc-1.12.0-historical-sanitized.zip) |

## Sanitization and validation

Known homelab DNS names, private network addresses, personal local paths and
host names were replaced with reserved examples. Configured connection defaults
were cleared and private deployment-status notes were omitted where present.
Each snapshot includes `SANITIZATION.json` with original/sanitized file hashes and
omissions. No replacement map containing the private values is distributed.

Python syntax, JSON/Compose parsing, archive integrity and SHA-256 checksums were
checked. Scans cover known environment identifiers and common credential patterns;
this is not a guarantee that historical code has no vulnerabilities. No fresh
Docker builds, live-provider tests or certificate issuance were performed.
Historical defects, obsolete branding and old inline Compose limitations remain.
Original documentation may be stale. Back up data and inspect before any use.

The collection is one retrospective archive release containing separate downloads
for each recovered version. It does not alter existing release tags or imply that
missing versions have been recovered. The current repository license status also
applies; public availability alone does not grant an open-source license.
