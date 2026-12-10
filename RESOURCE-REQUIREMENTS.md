# ARC resource sizing — 1.19 development assessment

## Measured workload

A live Linux container monitored 98 grouped hostnames with four workers and a five-minute interval. The first observed cycle took 7.886 seconds elapsed and 0.613 process CPU-seconds; process peak RSS was 54,048 KiB (about 53 MiB). Persistent state was about 141 KiB before customer uploads. The final development image measured 226,590,813 bytes (about 216 MiB). A Docker idle sample showed 37.13 MiB memory and 0.01% CPU; this is a point-in-time sample, not a sustained average. These are observations for this installation, not a capacity guarantee or long-duration load test. DNS/proxy providers, the container manager and operating system have their own resource needs.

## Initial allocation recommendation

| Allocation | Small deployment | Recommended starting point |
|---|---|---|
| CPU | 1 shared vCPU | 1 vCPU |
| ARC runtime RAM | 256 MiB provisional floor | 512 MiB |
| Docker image/build free space | At least 2 GiB provisional | 4 GiB free for rebuilds and rollback images |
| Persistent ARC data | 256 MiB | 512 MiB or more with backups |
| Dedicated Linux Docker/LXC disk | OS/Docker not included above | 8 GiB starting allocation |

Allow about 1 GiB RAM during source builds, especially alongside other containers. Avoid reserving additional CPU cores until observed load warrants it. The application does not need its own VM/LXC; keep the existing Docker host if it has headroom. RAM floors are estimates based on observed usage, not tested hard limits.

## Growth and limits

Images are limited to 2 MiB each and 100 MiB total. Latest check results replace previous results rather than accumulating an unlimited metric history. The dashboard supports up to 1,000 grouped services in this beta, with four check workers. Unreachable services increase cycle duration. A new cycle starts after the previous one completes plus the configured interval, so no overlapping check storm is generated. Consider longer intervals for large inventories. Back up `/state`, including customer images and private SMTP settings, to a protected location. Existing operation audit logs remain subject to normal storage planning.

## Validation limits

This pass validates one real Pi-hole/Cloudflare/NPM/DDNS installation. AdGuard Home, Caddy and deSEC remain experimental; Caddy route health and direct AdGuard resolver checks are not yet fully supported. SMTP TLS and STARTTLS were exercised against a disposable local TLS relay; real mailbox delivery requires the user's SMTP configuration. Public-route probes originate from ARC and do not establish independent external reachability.
