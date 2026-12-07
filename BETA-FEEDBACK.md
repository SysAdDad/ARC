# Alternative integrations: beta disclosure and feedback

AdGuard Home, Caddy and deSEC adapters are experimental and **have not yet been tested
against live installations**. Their automated tests use contract fixtures and isolated
HTTP checks. These tests validate selected behavior and safeguards, not real-version
compatibility, reliability or production readiness.

Other alternatives shown as planned do not yet have connection adapters. This notice
applies to alternative integrations; it does not imply all providers have equal features.

Beta feedback is encouraged. Reports of successful connections are as useful as bug
reports. Include:

- ARC version/build and installation method.
- Provider name and exact version (or hosted provider).
- Operation attempted, expected result and actual result.
- Reproduction steps and sanitized error messages/logs.
- Whether existing records/routes were preserved and how any recovery was performed.

Remove passwords, API tokens, session cookies, private network details and unrelated
personal data before sharing. Do not include credential files or a full settings export.
Use disposable records/services when possible. Do not use the beta as the sole manager
of critical DNS or proxy configuration. A successful connection read does not prove
write access, certificate issuance or public reachability.

Share feedback at https://github.com/SysAdDad/ARC/issues when the public repository
is accessible. No telemetry or
feedback is sent automatically by ARC.
