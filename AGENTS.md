# Contributor notes

Use Node 24, npm and strict TypeScript. Keep the two package locks current.
Run npm run typecheck, npm run lint and npm test at the root. Integration tests
need Docker. Build the dashboard with npm --prefix apps/web run build.

Keep synthetic data visibly labeled. Treat report contents as untrusted data.
Never materialize a report, Results entry or unbounded output list in memory.
When changing the parser, run all-critical and no-critical benchmarks and
verify the complete HTTP round trip against Compose. State what each
measurement covers. Avoid logging report contents and credentials.
