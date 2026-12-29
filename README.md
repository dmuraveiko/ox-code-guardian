# Code Guardian

[![Verify](https://github.com/dmuraveiko/ox-code-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/dmuraveiko/ox-code-guardian/actions/workflows/ci.yml)

Submit a public GitHub URL and get a scan ID immediately. A worker clones
the default branch, runs Trivy and saves only `CRITICAL` vulnerabilities
in PostgreSQL. Both report parsing and unpaged HTTP responses are streamed.

The key constraint: **one Results element can be larger than the Node.js
heap**. The parser reads individual tokens and can persist findings before
their target path appears. The API and worker each run under a **200 MiB**
limit. PostgreSQL runs separately.

[Demo video · synthetic data](docs/demo.mp4) · [Memory measurements](docs/memory-management.md) · [Architecture](docs/architecture.md) · [AI workflow](docs/ai-workflow.md)

## Quick start

Docker Compose v2 is sufficient. Allow several GiB for the build, checkout,
reports, database and Trivy cache (about 1.9 GiB for the cache alone).

```sh
git clone https://github.com/dmuraveiko/ox-code-guardian.git
cd ox-code-guardian
docker compose up --build --wait --wait-timeout 120
```

Open the [dashboard](http://127.0.0.1:3088) or [Swagger UI](http://127.0.0.1:3088/docs/).

- **Repository → Start** runs the full workflow. Enter your public NodeGoat
  fork URL or another repository you have permission to assess. The worker
  needs GitHub and Trivy registry access. The first run downloads the database.
- **Upload JSON** tests ingestion with an existing Trivy report.
- **Demo → Run demo** uses synthetic data without fetching a repository.

The dashboard polls every two seconds. Only parsing has a measurable
percentage. The UI shows the checked-out revision and scanner version for
repository jobs. This is a local, single-user service without authentication.
Keep the loopback binding. Use `docker compose down` to stop it; volumes persist.

![Code Guardian showing synthetic results](docs/dashboard.png)

## Evidence

| Workload | Result |
| --- | --- |
| NodeGoat fork, cold then warm database cache | Worker 17.52 s then 1.60 s, sampled worker cgroup peaks 199.98 then 193.76 MiB, no OOM |
| 500 MiB synthetic HTTP upload, Target last | 512,000 processed, 5,120 critical rows and targets received, 14.49 s including generation and transfer |
| 1 GiB synthetic upload through HTTP, disk, PostgreSQL and throttled download | 1,048,576 processed, 104,860 critical rows received, 96.63 MiB sampled worker peak RSS |
| 5 GiB parser with counting sink | 5,242,880 processed, 524,290 critical, 81.09 MiB peak process RSS |
| 500 MiB parser with every row critical | 512,000 emitted, 79.69 MiB peak process RSS |

The 500 MiB rows are from the [order-independent parser checks](docs/memory-management.md#order-independent-targets-before-and-after).
The 1 GiB, 5 GiB and cold/warm figures above are earlier measurements.
The upgraded dashboard also passed a live scan of the same fork.

Node RSS excludes Git and Trivy. The cgroup includes child processes,
kernel memory and filesystem cache. Reaching the limit without an OOM
does not guarantee headroom for larger checkouts.

The earlier 1 GiB run used a host bind mount for reports after a full
Docker disk caused an upload to return 507. The current 500 MiB check
uses fresh named volumes. Parser-only measurements exclude the database.

### One-command memory check

With Node 24, `npm ci` and an idle, freshly built Compose stack, run
`make verify-oom`. It checks two 500 MiB synthetic parser extremes, an
HTTP round trip with Target last and a slow reader, cleanup, OOM events and restarts.
See [verification instructions](docs/verify-oom.md) for a no-Make command,
a JSON report, the optional cold/warm repository scan and SIGKILL recovery.
The [intentional OOM test](docs/oom-kill.md) runs only in a separate,
disposable container. It is not part of the application benchmark.

## How it works

```mermaid
flowchart LR
  UI[React] --> API[Fastify REST and GraphQL]
  API -->|Upload| Disk[(Private report files)]
  API -->|Admit job| PG[(PostgreSQL)]
  PG -->|Lease| W[Worker]
  Disk --> W
  W -->|Repository jobs| G[Git + Trivy] --> Disk
  W --> T[Token projection]
  T -->|Critical findings by result index| PG
  T -->|One target per matching result| PG
  PG -->|Seek pages| API
```

- The [service](src/service.ts) validates the URL and streams uploads to disk.
  Repository jobs queue immediately. Uploads are acknowledged after the
  file is renamed and the queue transaction commits.
- The [worker](src/worker.ts) takes one job at a time. Lease fencing prevents
  stale workers from publishing results. The [scanner](src/scanner.ts)
  writes JSON to a private workspace, removed after processing. Partial
  results stay hidden. Expired leases allow at most three total attempts.
- The [parser](src/stream.ts) extracts fields on the exact vulnerability path
  with bounded buffers. Target may precede or follow the findings. See the
  [input contract](docs/memory-management.md#input-contract) for limits.
- The [store](src/db.ts) writes at most 250 rows or 512 KiB per batch. The
  unpaged response reads 64 rows per query. No connection is held between pages.
- The [design notes](docs/architecture.md) cover failure recovery, disk
  budgets, security assumptions and trade-offs. Before upgrading, back up
  the database and [stop both roles](docs/architecture.md#target-storage-and-upgrades).

## HTTP examples

```sh
base=http://127.0.0.1:3088
curl -sS "$base/api/scan" -H 'Content-Type: application/json' \
  -d '{"repoUrl":"https://github.com/YOUR-ACCOUNT/NodeGoat"}'

# Poll with the scanId returned above. Omit limit to stream all matches.
curl -sS "$base/api/scan/REPLACE-WITH-SCAN-ID?limit=25"

# Synthetic only, no clone.
curl -sS "$base/api/demo" -H 'Content-Type: application/json' \
  -d '{"repoUrl":"https://github.com/example/demo"}'

# Substitute a local report file to import real report data.
curl -sS "$base/api/reports?repoUrl=https://github.com/example/project" \
  -H 'Content-Type: application/json' --data-binary @report.json
```

All three POST routes return HTTP 202 with a scanId and status Queued. Processing transitions
through Scanning to Finished or Failed. The source is `repository`, `demo` or `upload`.

| Endpoint | Behavior |
| --- | --- |
| GET /api/scan/:scanId | Summary and streamed JSON array once finished |
| GET /api/scan/:scanId?limit=25&offset=0&q=demo | Filtered page with matching total, limit 1–100 |
| GET /api/scans | 50 newest summaries |
| GET /health/live and /health/ready | Process and database checks |
| GET /metrics | API process and HTTP metrics |
| POST /graphql | Repository mutation and paged result service |

```graphql
mutation StartRepository {
  startScan(repoUrl: "https://github.com/YOUR-ACCOUNT/NodeGoat") { scanId status }
}

query Report($id: ID!) {
  scan(scanId: $id, limit: 25) {
    status stage attempt processed progressPercent
    commitSha scannerVersion
    criticalCount
    criticalVulnerabilities { vulnerabilityId packageName fixedVersion }
  }
}
```

## Development and verification

```sh
npm ci
npm --prefix apps/web ci
npm run typecheck
npm run lint
npm test
npm run build
npm --prefix apps/web run build
(cd apps/web && npx playwright install chromium)
E2E_URL=http://127.0.0.1:3088 npm --prefix apps/web test
```

Vitest uses Docker through Testcontainers. Without E2E_URL the browser suite
starts a preview and uses controlled API fixtures. The [CI workflow](.github/workflows/ci.yml)
also exercises the Compose stack and exports benchmark results. By default
the repository UI test mocks its API; backend tests use stand-in executables
for deterministic error cases. To test the full live path on your own fork
from the project root, run the following separately (requires network access
and creates a history entry):

```sh
E2E_URL=http://127.0.0.1:3088 NODEGOAT_FORK=https://github.com/YOUR-ACCOUNT/NodeGoat \
  npm --prefix apps/web test -- -g 'live NodeGoat'
```

Outside Compose use a POSIX host with Git, CA certificates, /bin/rm and
[Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
on PATH. Set TRIVY_CACHE_DIR to an absolute writable directory to reuse the
database between jobs. For a combined local process set DATABASE_URL to a development PostgreSQL
database and run `npm start` after building. Set MODE to api or worker to
split the roles. Both must share REPORT_DIR. Use `npm run dev` for watch
mode and `npm --prefix apps/web run dev` for Vite.
