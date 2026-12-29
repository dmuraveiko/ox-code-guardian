# Negative control: an intentional OOM kill

This optional test checks whether Docker reports a **real** cgroup OOM kill.
It does not touch the running application, use report data or test retries.

Use Node 24, Linux cgroup v2 (including Docker Desktop), Docker CLI access
and the local `node:24-bookworm-slim` image. If absent, pull that image first
with `docker pull node:24-bookworm-slim`. From the project root:

```sh
node --experimental-strip-types scripts/verify-oom-kill.ts
```

The script creates one disposable non-root container with no network or
host mounts, a read-only root filesystem, a 64 MiB limit and zero swap.
It verifies the effective limits before Node attempts a **synthetic**,
fixed 96 MiB allocation filled with non-zero bytes. The parent checks the
probe marker, exit 137 **and** Docker's `State.OOMKilled=true`; sending a
plain SIGKILL would not suffice. The container is removed in `finally`.

The [positive memory checks](verify-oom.md) instead require **no** new OOM
events or restarts for the 200 MiB application services. The separate
SIGKILL integration test covers recovery after losing a worker. Neither
implies an arbitrary repository will fit in the scanner's memory budget.
