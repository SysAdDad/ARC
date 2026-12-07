# Choose how to run ARC

Arcane is the default container manager. Portainer, Dockge and plain Docker
Compose are alternatives; this choice is independent of internal DNS, public
DNS, proxy and DDNS providers. ARC connects existing services. It does not
install or remotely administer these managers.

## Common setup

Use a Docker host with an unused host port and persistent storage for `/state`.
Choose an administrator password in `ARC_ADMIN_PASSWORD`. Start with
`ARC_ENABLE_WRITES=0`. Set protected namespaces before enabling writes.
The default listener is loopback on port 8008; set `ARC_BIND_IP` to a trusted
host address for remote access. Put HTTPS in front of ARC where appropriate.
Keep passwords, tokens and `.env` out of Git. ARC itself needs no Docker socket,
manager token or manager administrator password.

Recipes preserve the existing `ARC-TEST` container, volume and network names.
These fixed names permit one test instance per Docker host. For another instance,
change all names, host port and volume deliberately. Do not point a new instance
at an existing settings volume without a backup. Changing managers does not move
or automatically import your saved settings.

## Arcane — default

1. Create a fresh production project using `compose.production.yaml`. Keep existing deployments on their current recipe/resource names unless intentionally migrating storage.
2. Set the variables from `.env.example` in the project environment.
3. Build and start. The Docker builder fetches the public `v1.15.0-beta.1` tag;
   it needs outbound GitHub, base-image registry and package-repository access.
4. Check project logs and health, then open your chosen host and port.

The recipe does not contain application sources or provider credentials. It
follows a public release, even if the recipe is copied from a development branch.
To build private development code, check out the full source and use `compose.yaml`.

Official guide: https://getarcane.app/docs/docker/projects

## Portainer — Docker Standalone

This guide avoids assuming that the web editor builds local source folders.
Build the image on the **same Docker host/environment** used by the stack first:

```sh
git clone --branch main --depth 1 https://github.com/SysAdDad/ARC.git ARC-TEST
cd ARC-TEST
docker build -t arc-test:1.15.0 .
```

Then create a Docker Standalone stack in Portainer. Paste or upload
`compose.portainer.yaml` and enter the common environment variables in Portainer.
It uses the image built above and does not try to pull an unpublished image.
Deploy, check container health and open your chosen host and port.
A remote Portainer environment requires building the image on that environment,
not on the Portainer server. Docker Swarm is not covered by this recipe.

Official guide: https://docs.portainer.io/user/docker/stacks/add

## Dockge

Place the full checked-out `main` source in a new `ARC-TEST` folder under
Dockge's configured stacks directory (commonly `/opt/stacks`). Keep `compose.yaml`,
`Dockerfile` and all source files together. Copy `.env.example` to `.env` and set
your values privately. Rescan/import the stack in Dockge if needed, build the image
and start the stack. Check logs and container health before opening ARC.

Official guide: https://github.com/louislam/dockge

## Docker Compose — without a manager

On the target Docker host, clone the release tag as above, copy `.env.example` to
`.env`, fill in the common variables and run:

```sh
docker compose -f compose.production.yaml up -d --build
docker compose ps
```

Official guide: https://docs.docker.com/reference/cli/docker/compose/up/

## Beta validation disclosure

Portainer, Dockge and plain Docker Compose installation paths have **not been
live-tested for this beta**. Arcane's newly simplified Git-build recipe also needs
a fresh live build. Compose parsing and automated application tests do not prove
manager compatibility. Feedback is encouraged: include manager, Docker and Compose
versions, the recipe used, and sanitized errors. Never share credentials.

AdGuard Home, Caddy and deSEC integrations separately remain experimental and
untested against live installations; deployment choice does not change that status.

## Port settings and repository roles

New production deployments default to **8008** on the host; ARC still listens on
**8090 inside the container**. Set `ARC_PORT` to remap the host port. Set
`ARC_BIND_IP` to the host address you intend to publish. The recipes accept the
older `ARC_TEST_PORT`, `ARC_TEST_BIND_IP` and `ARC_TEST_ENABLE_WRITES` variables
when their newer equivalents are not set; an explicit `ARC_PORT` takes priority.
Existing explicit port choices are not automatically changed.

`SysAdDad/ARC` is the public production repository (`main`; application releases
are tagged). `SysAdDad/ARC-DEV` is private development (`dev`). Development uses
port **18092** and fresh-user testing uses **18095**, with separate Compose recipes
and volumes. Test is an instance of a development candidate, not a third GitHub
repository. Those ports are not changed by the production default.

Previously published release ZIPs and tags retain their original recipes. Use
the current repository recipes for the new default, or explicitly remap an older
recipe's host port. Do not replace an existing settings volume while changing ports.
