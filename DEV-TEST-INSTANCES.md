# Development and new-user testing

- `arc` is the separately configured production installation on port 8008, using
  public ARC/main packaging with application source pinned to v1.15.0-beta.1.
  Use compose.production.yaml and ARC_PORT for production. Do not reset it.
- `arc-dev` follows private ARC-DEV/dev using compose.yaml. Enable Sync Files
  in Arcane so the Dockerfile and application assets are downloaded beside it.
  The development root compose.yaml matches compose.dev.yaml so Sync Files cannot
  overwrite the selected recipe with the public test recipe.
  It opens the advanced workspace (ARC_SETUP_WIZARD=0), retains the former test
  settings volume explicitly, and uses port 18092 by default.
- `arc-test` uses compose.user-test.yaml on the same Docker host and the candidate
  image built by arc-dev. It uses an independent empty volume and port 18095.
  Its container is ARC-TEST-USER to avoid colliding with the retired ARC-TEST
  container. Set your own ARC_ADMIN_PASSWORD before starting.

The 1.16.0-dev.1 candidate adds a first-run guide: Welcome, service choices,
connection forms, and review. Setup progress is installation-local. Credentials
are saved only by the existing explicit Test and save controls. Next does not
save connection fields. No provider records, write mode or automatic sync are
changed by finishing the guide. DDNS helper host setup remains separate.

This is not an in-app administrator-password creation screen: Docker/Arcane
administrator configuration is still required before the first browser login.
To repeat the new-user test, archive the completed test project and provision a
new empty test volume after preserving any wanted data. Do not clear production
or development state. Alternative services retain their beta disclosures.

No local demo server is needed for either instance. Publishing a development
candidate does not change the public ARC release or production deployment.
