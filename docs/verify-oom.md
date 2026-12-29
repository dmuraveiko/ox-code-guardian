# Verify memory and recovery

Use a dedicated, idle Compose project with **no other submissions**. Run
from the repository root with Node 24, npm, Docker Compose v2 and Linux
cgroup v2. Both Node containers need 200 MiB limits with swap disabled.
The stack includes PostgreSQL outside those limits. Allow several GiB for
the images, WAL and reports, and at least 700 MiB in host temporary storage.
An optional real scan can consume several more GiB for DB updates and a
checkout. Use a fresh project name and free loopback port if these are taken.

```sh
export COMPOSE_PROJECT_NAME=guardiancheck GUARDIAN_PORT=31857
export COMPOSE_FILE=docker-compose.yml
npm ci
docker compose up --build --wait --wait-timeout 120
make verify-oom OOM_REPORT=memory-results.json
```

Without Make, use `npm run build && OOM_REPORT=memory-results.json node dist/scripts/verify-oom.js`.
Omit OOM_REPORT to print only. An existing output file is not overwritten.
The check adds a synthetic history row. No real repository is fetched.

1. Launch two disposable, network-disabled containers from the running
   worker image. Each generates a **synthetic** 500 MiB report with one
   large Results element. Count matches without a database: 0 and 512,000
   out of 512,000. Node max RSS covers fixture generation and parsing;
   reported parser time excludes generation. The heap sample is not RSS.
2. Upload a separate **synthetic** 500 MiB file through REST, with the
   only Target **after** the array of 512,000 vulnerabilities. Wait for
   PostgreSQL publication, then count both 5,120 severity markers and 5,120
   matching target markers across chunk boundaries
   in a throttled download. Check HTTP status, totals and the JSON suffix.
   This checks delivery, not a byte-for-byte comparison. Elapsed time
   includes generation, upload, polling and download.
3. Check that temporary files disappear, the services keep their original
   identity and start time, and neither OOM nor restart counters increase.
   During HTTP work the monitor waits 200 ms between Docker sampling calls.
   It records independent maxima for total cgroup usage, anonymous memory
   and file cache. These peaks are **not additive**. Sampling can miss spikes;
   the helper processes also consume some memory.

## Optional real scan pair

To test the scanner separately, use a public fork you control:

```sh
npm run build
node dist/scripts/verify-oom.js https://github.com/YOUR-ACCOUNT/NodeGoat
```

This opt-in mode **replaces** the synthetic run. It creates two repository
jobs and prints bounded metadata only. It never deletes a cache. An empty
Trivy volume gives a cold first run; the second run reuses that volume.
A present database file does not guarantee that Trivy skips its update.
Compare the two revisions before comparing timings. Each run checks one
bounded result page, provenance, first-attempt completion, cleanup and
container health counters. Node worker time excludes cleanup and transfer.
Use `docker compose down` to stop this stack; its volumes persist.

To compare field order alone, keep the same running stack and use:

```sh
node dist/scripts/roundtrip.js 500 1
node dist/scripts/roundtrip.js 500 1 --target-last
```

## Failure injection

The [optional Docker negative control](oom-kill.md) deliberately exceeds
a disposable 64 MiB container limit. It must not be run inside the worker.


`npm test -- test/db.test.ts` starts a temporary PostgreSQL instance, holds
the second batch with a transaction lock, kills the worker with SIGKILL and
starts another process. The test advances the lease timestamp in SQL rather
than waiting a minute. It verifies that partial rows stay invisible, the
replacement emits no duplicate IDs, and the upload is removed after success.
Separate tests cover the last allowed claim, stale writes and retry delay.
