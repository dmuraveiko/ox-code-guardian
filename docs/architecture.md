# Design decisions

## PostgreSQL as the queue

A single database owns admission, state transitions and persisted findings.
This avoids a second coordination system. A short transaction serializes
admission at 100 active jobs. A worker claims one row with FOR UPDATE SKIP
LOCKED, then releases the lock before processing. A busy worker processes
one file at a time. Idle workers poll every 500 ms.

The lease lasts 60 seconds and the worker renews it every 15 seconds. Every
batch locks the parent and checks ownership in the same transaction as the
insert. On recovery a replacement worker deletes the abandoned prefix,
rotates the lease and replays the file. A stale worker cannot publish
results or delete an upload owned by the replacement. Delivery is at least
once. A terminal status gates visibility. Failure resets the count and
removes partially written rows. Database unavailability can defer recovery
until a lease expires. Only lease loss triggers automatic replay. After the first
and second expiry, claim waits an extra 5 and 10 seconds respectively.
A third expiry becomes Failed / RETRY_EXHAUSTED on the next eligible claim.
Known clone, scanner, format and capacity errors fail immediately.

```mermaid
stateDiagram-v2
    [*] --> Queued
    Queued --> Scanning: claim
    Scanning --> Scanning: expired lease / fenced replay
    Scanning --> Finished: publish
    Scanning --> Failed: handled error or final lease expiry
```

The public status stays Scanning during RetryWait. Only the current lease
can update stage, progress or provenance. A new claim resets all three.
The checkout's actual HEAD and the Trivy CLI version identify the attempt;
they do not pin the vulnerability database. Percentages describe report
bytes consumed, not clone or scanner progress. Updates are awaited and
throttled to about one per second during parsing; final validation and
flush must succeed before reporting 100%.

## Separating disk, heap and database

A statfs check leaves a 128 MiB margin on the destination filesystem.
Uploads check Content-Length when supplied and recheck every ~8 MiB.
The worker checks before creating demos or cloning and before scanning,
including a configured Trivy cache directory. This is not a reservation:
concurrent writers, database capacity and unknown checkout sizes still
require handling disk errors. A failed admission returns 507 for ENOSPC;
a queued worker records DISK_FULL when the database remains writable.

Uploads are streamed into a private file and atomically renamed before
enqueue. A crash between those steps can leave an orphan. Every ten minutes
the worker checks for orphaned or terminal files older than an hour.
The worker removes files on normal completion and on handled failure.
Shutdown aborts the parser and leaves the upload available for replay.
Demo files and repository workspaces have lease-specific names. A retry
clones again and may observe a different commit if the default branch moved.

## Repository worker

The worker revalidates the HTTPS GitHub URL and performs a shallow clone
without redirects, credentials or interactive prompts. No build, dependency
installation or submodule checkout is requested. Git and Trivy run with an
allowlisted environment from the private workspace, outside the checkout.
[Trivy fs](https://trivy.dev/docs/latest/references/configuration/cli/trivy_filesystem/)
uses the vulnerability scanner, one parallel task and offline dependency
resolution. Database updates still need network access. The Compose worker
has a writable cache volume separate from its temporary files.

The worker drains stderr without logging it, detects common disk-full
diagnostics and maps other command failures to CLONE_FAILED or TRIVY_FAILED.
Shutdown, lease loss or the 30-minute deadline terminates the current POSIX
process group. Repository workspaces are removed before publication on
success and in finally on errors. A failed cleanup is logged and left for
the sweeper. Upload deletion follows the terminal database commit so that
a replacement worker can still replay an interrupted import. A hard crash
relies on the periodic sweeper. Compose requests up to three worker restarts
on failure. A stopped worker requires operator intervention.

Git, Trivy and Node share the worker's 200 MiB limit. Go's memory target is
soft. Large repositories, database updates and scanner output can exhaust
memory or disk independently of the streaming parser. Job RSS measures Node
alone; duration includes cloning and scanning for repository jobs. Measure
the worker cgroup separately on a fresh stack (including a cold cache).
No per-checkout disk quota or network sandbox is provided.

The REST controller streams unpaged output as one JSON document. The
database reader seeks by indexed sequence in groups of 64. Slow clients
apply backpressure without holding an open database transaction. A failure
after HTTP headers have been sent can truncate the document. Clients should
retry. Interactive clients use bounded pages. Offset pagination supports
random page access, though deep offsets and text searches can be expensive.
GraphQL uses bounded pages and rejects aliases and named fragment spreads.

## Operational boundaries

Use the default loopback binding for local evaluation. There is no user
authentication, tenant isolation or retention policy for completed findings.
The sample database password is local-only. Reports can include sensitive
metadata. Use synthetic or sanitized data. Only repository jobs fetch code. Uploads accept up to 6 GiB per file and two simultaneous
streams per API process. Budget disk separately for the files, PostgreSQL
data, WAL and indexes. Concurrent requests and large selected fields can
increase memory beyond the measured workloads.

For a multi-host deployment, replace the shared volume with private object
storage, add admission quotas per tenant, establish retention and encryption
policies, and add an operator workflow for exhausted jobs. Track queue
age, failed imports, lease expirations and disk availability before increasing
concurrency.

## Target storage and upgrades

The key is **(scan ID, result index)**, not a filename. Two Results elements
may legitimately have the same path. A finding stores the index immediately;
at the end of a matching result the parser emits exactly one target row.
Zero-match results create no target rows. The two bounded batches may flush
in either order, so each table references the parent scan rather than
requiring an immediate cross-table foreign key. Both writers verify the
current lease inside their transactions. Failure and replay clear both
tables. Only Finished exposes findings, after **both** final flushes.
After the final expired attempt, the worker removes the upload immediately
after the failure transaction commits; the sweeper is the fallback.

On startup the migration adds a nullable bigint index to older findings,
makes the original target column optional and creates scan_targets with a
composite primary key. No full-table backfill is required. Search, pagination
and streaming all use the same left join and fall back to the original
inline target for historical rows. The internal index is not an API field.
This saves repeated path text for large matching results, but the new index
and target table also cost space, especially for single-finding results.

Stop old API and worker instances together before upgrading. Keep a database
backup. Do not mix versions: earlier readers cannot resolve a normalized
target. To roll back, stop both roles, restore a matching pre-upgrade
database snapshot and start the previous images. Preserve any newer data
separately before restoring. Reverting images alone is not a data rollback.

## Production alternative — not part of this POC

The measured default remains one 200 MiB API and one 200 MiB worker. A
production deployment could separate scanner failures from report processing:

```mermaid
flowchart LR
  API --> Queue[(Job state)]
  Queue --> Scanner[Isolated scanner job]
  Scanner --> Store[(Private immutable report)]
  Scanner -->|Publish artifact reference| Queue
  Queue --> Parser[Bounded parser worker]
  Store -->|Stream| Parser
  Parser --> DB[(Findings and targets)]
```

Give each scanner job its own CPU, memory, ephemeral storage and network
policy. Publish a report reference only after successful upload. Fence it
with the attempt token, record the checkout revision and database snapshot,
and delete abandoned objects by lifecycle policy. The parser can then retry
without cloning again. This adds coordination, storage and transfer costs;
it does not make Trivy memory-bounded.

For multiple customers, derive the tenant from authentication, scope jobs,
artifacts and findings by tenant, enforce database row-level policies and
isolate storage credentials. Apply per-tenant concurrency, byte quotas,
retention and fair queue selection. Those controls are design proposals,
not features of this unauthenticated loopback demo.
