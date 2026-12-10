# Deployment options

ARC runs with Docker Compose. Arcane is the default management option; Portainer, Dockge, and the Docker Compose command line are alternatives. No container manager API connection is required by ARC.

Clone the complete repository before building. Set your administrator password in `.env` using `.env.production.example` for production, or `.env.example` for dev and test. These templates contain placeholders only.

- **Arcane:** connect the repository, synchronize all files, and select `compose.arcane.yaml`. Configure environment values in Arcane. Compose-only synchronization is insufficient because `build: .` requires the source files.
- **Portainer:** provide the full Git checkout as the build context and use `compose.portainer.yaml`. Check your Portainer deployment mode supports local builds.
- **Dockge:** place the full checkout in a stack directory and use `compose.yaml`.
- **Command line:** run `docker compose up -d --build` from the checkout.

Default host ports are production 8008, development 8006, and test 8007. Port and bind address can be overridden through environment values. The application listens on port 8090 inside its container.

New state volumes open the setup wizard with no provider connections. Existing volumes preserve their settings, credentials, records in ARC's service registry, and setup progress. Do not remove a volume to upgrade. Back it up before upgrading.

The application starts with live writes disabled and administrator confirmation enabled. Enter credentials inside ARC, test the connections, then enable writes deliberately. Keep remote administration on a trusted network or behind a properly configured HTTPS proxy.

Use separate volumes and project names when running multiple installations. See [instance recipes](DEV-TEST-INSTANCES.md) and [release notes](RELEASE-NOTES.md).
