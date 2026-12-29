# Processing a report larger than the heap

A report can have a single `Results` entry containing millions of findings. The
parser in [stream.ts](../src/stream.ts) reads the file in 32 KiB chunks and
projects selected string fields from `Results[*].Vulnerabilities[*]`. It never
assembles a whole result, vulnerability, description, or list of matches.

## Data flow and limits

1. A Node stream pipeline passes each chunk through a streaming UTF-8 decoder.
   Invalid byte sequences fail the import. The tokenizer runs synchronously
   once per chunk, avoiding a promise per token. Packing is disabled for
   strings and numbers, so unknown scalar data can be discarded incrementally.
2. The projection tracks up to 128 nested scopes. It only records the current
   target and six finding fields. Each selected value is capped at 8,192
   UTF-16 code units. The parser also checks the length of pending packed keys
   between chunks. This permits processing a very large ignored description.
3. At the end of one finding, an exact `CRITICAL` match goes into a batch.
   A separate batch receives one target per result with critical matches.
   A batch contains at most 250 findings and at most 512 KiB of summed JSON
   row sizes. The two independent batches together hold at most 1 MiB
   of estimated serialized payload. JS object, allocator and driver overhead
   contribute additional memory.
4. The sink is awaited before accepting another batch. A slow database holds
   up the consumer, so the file stream can prefetch only up to its own buffer.
   Cancellation, parse errors and sink failures reject the pipeline. Persisted
   batches are private to the job until completion.

The retained application state scales with chunk size, nesting limits, selected
field lengths and the batch budget. Disk usage scales with input size and the
number and size of saved rows. A 150 MiB old-space limit still leaves young
generation, native buffers and other allocations outside that limit.

### Input contract

Supply a UTF-8 JSON object with a `Results` array. Null or empty results are
accepted. Only after a successful CLI run, a top-level numeric `SchemaVersion`
and string `ArtifactType` allow an omitted `Results` field (no targets).
Uploads still require `Results`. A result can omit `Vulnerabilities` or set it to null. Each finding
needs a string `Severity`. Critical entries also require `VulnerabilityID` and
`PkgName`. Missing optional fields are represented by empty strings.

The parser assigns each Results element a zero-based index. It can flush
findings under that index before encountering `Target`, even when the
Vulnerabilities array spans the entire input. At the closing brace the
parser emits the target once if there was a critical match. Missing targets
become empty strings. Duplicate top-level Results or per-result Target
keys fail the job. No mapping proportional to the number of results is
retained in Node. PostgreSQL resolves the association on read. See
[target storage](architecture.md#target-storage-and-upgrades).

## Order-independent targets: before and after

On Docker Desktop arm64, Node 24.24.0, each parser run processed the
same 500 MiB synthetic report (one result, 512,000 findings). The sink
counted matches, not database writes. The updated benchmark also checks
the target sink. Time excludes fixture generation; max Node RSS includes it.

| Input | Previous RSS MiB | New RSS MiB | Previous ms | New ms |
| --- | ---: | ---: | ---: | ---: |
| 0% critical | 78.77 | 78.27 | 2,580 | 3,448 |
| 100% critical | 78.70 | 79.69 | 3,899 | 2,750 |

The separate 1% HTTP workload went through the API, disk, PostgreSQL and
a throttled reader. Both deployments used fresh named volumes and a
200 MiB limit per Node service, with no swap. The previous run placed
Target first (14,728 ms). The final run put it **after all 512,000 records**
(14,494 ms), checked both marker counts and the first paged target, and
delivered 5,120 critical matches. These times include generation, transfer
and polling. Neither service had new OOM events or restarts; temporary
reports were removed. [Before counters](targets-before.json) ·
[After counters](targets-after.json).

For that single-result test the previous table repeated 22 bytes of target
text 5,120 times (112,640 bytes). The final table stored 22 bytes once
and 5,120 result indexes. These are **text payload** counts, not a measure
of total disk savings. Single runs do not establish a performance gain.
An intermediate run concurrent with other tests took 12,056 ms on the
0% parser case, illustrating why machine load matters.

The isolated [negative control](oom-kill.md) separately confirmed Docker
reported OOMKilled=true and exit 137 after a synthetic 96 MiB allocation
in a 64 MiB container. This was not an application or scanner failure.

## Earlier verification: progress and retry build

The [memory verifier](verify-oom.md) ran on Docker Desktop arm64, Linux
Node 24.24.0, fresh named volumes and no local override. Each service had
a 200 MiB limit with swap disabled; PostgreSQL ran separately. These
are single observations, not latency percentiles.

### Real repository, same checkout twice

Both runs returned the same checkout SHA
`c5cb68a7084e4ae7dcc60e6a98768720a81841e8` and Trivy 0.77.0. Neither
needed a retry. The worker interval starts after claim and ends after the
parser drains its last batch, before cleanup and final publication.

| Trivy DB at start | HTTP 202 ms | Worker ms | Node RSS MiB | Worker cgroup MiB | Anon MiB | File MiB | Samples |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Absent | 206 | 17,519 | 80.21 | 199.98 | 61.57 | 135.50 | 44 |
| Present | 11 | 1,602 | 84.58 | 193.76 | 66.34 | 116.95 | 9 |

The second job still cloned the repository. Network, filesystem cache
and process warm-up may also affect the difference. File pages are
partly reclaimable; a near-limit reading is not itself an OOM event.
Neither run increased OOM, OOM-kill or restart counters. The reports
directory was empty after each run. These figures are **not** a proof
that every repository will fit.

Peak columns are independent samples. They need not occur at the same
time and must not be added together. Node RSS excludes child processes.

## Earlier parser scaling measurements

These measurements predate normalized targets. To rerun with the current code:

Use Node.js 24 and enough free temporary storage for one input at a time.

```sh
npm ci
npm run build
for size in 100 500 1024 5120; do npm run benchmark -- "$size" 10; done
npm run benchmark -- 500 0
npm run benchmark -- 500 100
```

The [generator](../scripts/generate.ts) creates one result containing a single
array of synthetic findings. Each entry takes 1 KiB including its delimiter.
For integer MiB arguments the envelope adds 87 bytes. In each block of 100 rows
the first N rows have critical severity. The last block can be partial.
The [benchmark](../scripts/benchmark.ts) checks total records, exact critical
count, severity and batch length against a counting sink. It removes the file
on exit through a finally block.

Each row below represents a separate Node.js v24.12.0 process on macOS arm64,
with `--max-old-space-size=150 --max-semi-space-size=4`. Peak RSS comes from
`process.resourceUsage().maxRSS` and covers fixture generation and parsing.
Heap use is sampled every 20 ms while parsing and may miss short peaks.
Time covers the processing phase only and varies with concurrent machine load.
The benchmark isolates report processing. It excludes the web server,
PostgreSQL and container page cache. Verify the service separately under its
actual deployment limits.

![Four independent 10% critical runs with peak RSS between 81 and 84 MiB](./memory.svg)

| Input MiB | Critical setting | Rows read | Rows emitted | RSS MiB | Sampled heap MiB | Parse time ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 10% | 102,400 | 10,240 | 81.97 | 16.29 | 460 |
| 500 | 10% | 512,000 | 51,200 | 83.77 | 15.82 | 2,268 |
| 1,024 | 10% | 1,048,576 | 104,860 | 83.53 | 15.33 | 17,669 |
| 5,120 | 10% | 5,242,880 | 524,290 | 81.09 | 16.49 | 36,912 |
| 500 | 0% | 512,000 | 0 | 79.06 | 9.14 | 2,165 |
| 500 | 100% | 512,000 | 512,000 | 78.97 | 9.81 | 2,345 |

In a separate 5,120 MiB run using only `--max-old-space-size=150`, all
5,242,880 rows still parsed successfully, but peak RSS reached 226.84 MiB.
Adding the 4 MiB semi-space cap reduced room for V8 young-generation growth.
This may increase collection frequency. The 81.09 MiB result measures this
specific workload and runtime, without any guarantee of a universal RSS cap.
