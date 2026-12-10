# Development, test, and production

The private ARC-DEV repository has dev and test branches. Public ARC/main is the distribution source. All recipes start with the setup wizard and empty installation settings on a new volume. Existing volumes retain their settings.

| Installation | Compose recipe | Default port |
|---|---|---|
| Development | compose.dev.yaml | 8006 |
| User testing | compose.user-test.yaml | 8007 |
| Production | compose.production.yaml | 8008 |

Set your own ARC_ADMIN_PASSWORD and bind address. Clone the full repository before running Docker Compose. For Arcane Git Sync, enable file synchronization so the Dockerfile and application files are available. No service credentials or connections are bundled. Administrator confirmation is enabled by default; live writes start disabled. Each installation uses a separate persistent volume.
