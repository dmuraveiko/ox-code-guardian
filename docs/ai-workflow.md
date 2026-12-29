# AI-assisted development

Codex coordinated parallel work on the streaming parser, PostgreSQL queue,
dashboard and memory checks. The integration step connected the HTTP and
GraphQL APIs, worker and scanner. Separate agents reviewed the changes
without editing the implementation.

Three review findings shaped the design:

- A large Results element can exceed the heap even when the outer array
  is streamed. The parser projects token fields and stores targets by
  result index. The HTTP memory check puts the target **last**.
- A cancelled worker could keep renewing its lease. Renewal now stops on
  cancellation. A SIGKILL test checks replay after a committed batch.
- GraphQL aliases could multiply a bounded results page. The API rejects
  aliases and fragment spreads and limits query depth and page size.

Automated tests use real PostgreSQL, controlled scanner executables for
error paths and synthetic reports with known counts. The local acceptance
run also exercised an actual NodeGoat fork with Git and Trivy through the
dashboard and GraphQL. That network-dependent scan is not part of CI.
See [memory verification](verify-oom.md) for reproduction steps.
