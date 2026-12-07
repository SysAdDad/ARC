# Disposable TEST provider lab — prepared, not deployed

This lab is for live API compatibility tests. It does not replace or connect to
production DNS, does not publish ports 53/80/443 on the host, and has no deSEC token.
All resource names include TEST. Management ports bind to host loopback only.
The Docker network is internal; public certificate issuance is disabled in Caddy.
Images use floating official tags for disposable compatibility work, not release
reproducibility. Record the resolved image digests and versions when tests are run.

From this directory, `docker compose up -d` creates only these two TEST services.
Docker is not available in the current local workspace, so this has not been run.
Inspect existing host ports before running. Do not widen management-port bindings.

AdGuard setup: open http://127.0.0.1:18300 on the Docker host (or through a deliberate
local tunnel). Complete the vendor setup wizard with disposable credentials.
Use port 80 for the in-container management UI and retain its container-only DNS
listener. ARC reaches it through the shared TEST network as http://adguard-TEST.
The host UI is http://127.0.0.1:18301. Never point real clients to this resolver.

Caddy: admin API is http://caddy-TEST:2019 on the TEST network; server ID arc_TEST.
A test ARC container must be deliberately joined to ARC-provider-TEST-network.
Use a disposable HTTP backend on the same network. Production ARC is not joined.
Caddy's host admin port is http://127.0.0.1:18219 and test listener is port 18280.
No private-access policy, HTTPS upstream transport or certificate issuance is implied.

Live checklist:
- Record provider versions and image digests.
- Test connection reads, wrong credentials and redacted responses.
- Add/edit/delete a hostname under example.test in AdGuard; preserve unrelated rewrites.
- Add/delete an ARC-owned Caddy route; leave a manually created route untouched.
- Introduce an external config edit after preview and verify conflict rejection.
- Verify disabled writes, password confirmation, cleanup and restart persistence.

Do not run `down -v` until the disposable state has been reviewed for removal.
Destroying volumes is not required for ordinary stop/restart tests.

deSEC is deliberately absent: fixtures cover its contract, but true validation
requires an existing delegated test zone and restricted token entered privately in
ARC. Do not use a real service hostname or migrate nameservers as part of this lab.
