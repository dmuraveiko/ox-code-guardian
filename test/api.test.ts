import { randomUUID } from "node:crypto";
import {
	mkdir,
	mkdtemp,
	readdir,
	rm,
	symlink,
	utimes,
	writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import {
	PostgreSqlContainer,
	type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { buildApi } from "../src/api.js";
import { Store } from "../src/db.js";
import { ScanService } from "../src/service.js";
import * as storage from "../src/storage.js";
import { failure, Worker } from "../src/worker.js";

let pg: StartedPostgreSqlContainer;
let store: Store;
let api: Awaited<ReturnType<typeof buildApi>>;
let worker: Worker;
const dir = await mkdtemp(join(tmpdir(), "guardian-test-"));
const repoUrl = "https://github.com/example/demo";
const signal = new AbortController().signal;
beforeAll(async () => {
	pg = await new PostgreSqlContainer("postgres:17-alpine").start();
	store = new Store(pg.getConnectionUri());
	await store.init();
	api = await buildApi(new ScanService(store, dir, 1024 * 1024));
	worker = new Worker(store, dir, api.log);
}, 120000);
afterAll(async () => {
	await api?.close();
	await store?.close();
	await pg?.stop();
	await rm(dir, { recursive: true, force: true });
}, 30000);

it("queues the repository URL without waiting for a worker", async () => {
	const queued = await api.inject({
		method: "POST",
		url: "/api/scan",
		payload: { repoUrl },
	});
	expect(queued.statusCode).toBe(202);
	const { scanId, status } = queued.json();
	expect(status).toBe("Queued");
	expect((await api.inject(`/api/scan/${scanId}`)).json()).toMatchObject({
		status,
		repoUrl,
		source: "repository",
	});
	const job = await store.claim();
	if (!job) throw Error("Expected repository job");
	expect(job).toMatchObject({ scanId, repoUrl, source: "repository" });
	expect((await store.get(scanId))?.stage).toBe("Scanning");
	await store.fail(scanId, job.lease, "TEST", "Test ended");
});

it("queues the demo before any worker runs, shares results with GraphQL", async () => {
	const queued = await api.inject({
		method: "POST",
		url: "/api/demo",
		payload: { repoUrl },
	});
	expect(queued.statusCode).toBe(202);
	const { scanId, status } = queued.json();
	expect(status).toBe("Queued");
	expect((await api.inject(`/api/scan/${scanId}`)).json().status).toBe(
		"Queued",
	);
	await worker.once(signal);
	const full = (await api.inject(`/api/scan/${scanId}`)).json();
	expect(full.status).toBe("Finished");
	expect(full.source).toBe("demo");
	expect(full.criticalVulnerabilities).toHaveLength(11);
	const res = await api.inject({
		method: "POST",
		url: "/graphql",
		payload: {
			query:
				"query($id:ID!){ scan(scanId:$id,limit:2){ status attempt progressPercent processed commitSha scannerVersion criticalVulnerabilities{severity} } }",
			variables: { id: scanId },
		},
	});
	expect(res.json().data.scan).toMatchObject({
		attempt: 1,
		processed: 1024,
		progressPercent: 100,
		commitSha: null,
		scannerVersion: null,
	});
	expect(res.json().data.scan.criticalVulnerabilities).toEqual([
		{ severity: "CRITICAL" },
		{ severity: "CRITICAL" },
	]);
	expect(await readdir(dir)).toEqual([]);
});

function upload(payload: string) {
	return api.inject({
		method: "POST",
		url: `/api/reports?repoUrl=${repoUrl}`,
		headers: { "content-type": "application/json" },
		payload,
	});
}
it("streams past the default body limit, pages, filters and cleans up", async () => {
	const rows = Array.from({ length: 600 }, (_, i) => ({
		Severity: i % 2 ? "CRITICAL" : "LOW",
		VulnerabilityID: `DEMO-${i}`,
		PkgName: "test",
		InstalledVersion: "1",
	}));
	const ticket = await upload(
		JSON.stringify({ Results: [{ Vulnerabilities: rows }] }),
	);
	expect(ticket.statusCode).toBe(202);
	await worker.once(signal);
	const url = `/api/scan/${ticket.json().scanId}`;
	const full = (await api.inject(url)).json();
	expect(full.criticalVulnerabilities).toHaveLength(300);
	expect(full.source).toBe("upload");
	expect(
		(await api.inject(`${url}?offset=0`)).json().criticalVulnerabilities,
	).toHaveLength(25);
	const page = (await api.inject(`${url}?limit=1&offset=2`)).json();
	expect(page.criticalVulnerabilities[0].vulnerabilityId).toBe("DEMO-5");
	expect((await api.inject(`${url}?q=demo-599`)).json().criticalCount).toBe(1);
	expect(await readdir(dir)).toEqual([]);
});
it("fails malformed reports without publishing partial results", async () => {
	const ticket = await upload('{"Results":[');
	await worker.once(signal);
	const scan = (await api.inject(`/api/scan/${ticket.json().scanId}`)).json();
	expect(scan.status).toBe("Failed");
	expect(scan.criticalVulnerabilities).toBeUndefined();
	expect(await readdir(dir)).toEqual([]);
});
it("rejects invalid labels and oversized uploads", async () => {
	for (const url of [
		"http://github.com/x/y",
		"https://github.com/x/..",
		"https://user@github.com/org/repo",
		"https://github.com.evil.example/org/repo",
		"https://github.com/org/repo?ref=main",
		"https://github.com/org/%2e%2e",
		"https://github.com/org/repo\n",
	]) {
		expect(
			(
				await api.inject({
					method: "POST",
					url: "/api/scan",
					payload: { repoUrl: url },
				})
			).statusCode,
		).toBe(400);
	}
	expect((await upload(" ".repeat(1024 * 1024 + 1))).statusCode).toBe(413);
	expect(failure({ code: "ENOSPC" }).code).toBe("DISK_FULL");
	expect(
		(await api.inject("/api/scan/00000000-0000-0000-0000-000000000000"))
			.statusCode,
	).toBe(404);
});

it("rejects GraphQL response amplification and supports a normal mutation", async () => {
	const invalid = await api.inject({
		method: "POST",
		url: "/graphql",
		payload: { query: "{ x:scans{status} }" },
	});
	expect(invalid.json().errors[0].message).toContain("Aliases");
	const ticket = await api.inject({
		method: "POST",
		url: "/graphql",
		payload: {
			query: "mutation($url:String!){startScan(repoUrl:$url){scanId status}}",
			variables: { url: repoUrl },
		},
	});
	const { scanId, status } = ticket.json().data.startScan;
	expect(status).toBe("Queued");
	const job = await store.claim();
	if (!job) throw Error("Expected repository job");
	expect(job).toMatchObject({ scanId, repoUrl, source: "repository" });
	await store.fail(scanId, job.lease, "TEST", "Test ended");
});

it("cleans up a rejected upload and preserves the HTTP response on disk errors", async () => {
	const missingDir = join(dir, "missing");
	const temp = await buildApi(new ScanService(store, missingDir));
	try {
		const response = await temp.inject({
			method: "POST",
			url: `/api/reports?repoUrl=${repoUrl}`,
			headers: { "content-type": "application/json" },
			payload: '{"Results":[]}',
		});
		expect(response.statusCode).toBe(500);
		expect(response.body).not.toContain(missingDir);
	} finally {
		await temp.close();
	}
});

// Real child processes, deterministic synthetic output, no remote access.
it.each([
	["success", undefined],
	["clone", "CLONE_FAILED"],
	["trivy", "TRIVY_FAILED"],
	["full", "DISK_FULL"],
	["invalid", "PROCESSING_FAILED"],
] as const)(
	"runs the repository worker and cleans up: %s",
	async (mode, code) => {
		const bin = await mkdtemp(join(tmpdir(), "guardian-tools-"));
		try {
			await writeFile(
				join(bin, "git"),
				`#!/bin/sh
set -eu
if [ "$1" = -C ]; then
  [ "$2" = checkout ] && [ "$3" = rev-parse ] || exit 5
  echo 0123456789012345678901234567890123456789
  exit 0
fi
[ "$8" = "${repoUrl}" ] && [ "$9" = checkout ] || exit 3
[ -z "\${SQL_PASSWORD:-}" ] && [ "$HOME" -ef "$PWD" ] || exit 4
mkdir checkout
touch checkout/synthetic
[ "${mode}" != clone ] || exit 2
`,
				{ mode: 0o700 },
			);
			await writeFile(
				join(bin, "trivy"),
				`#!/bin/sh
set -eu
if [ "$1" = --version ]; then echo "Version: 0.77.0"; exit 0; fi
[ -f checkout/synthetic ]
[ "$1" = fs ]
while [ "$1" != --output ]; do shift; done
[ "$3" = checkout ]
case "${mode}" in
trivy) echo "untrusted diagnostic" >&2; exit 1 ;;
full) echo "No space left on device" >&2; exit 1 ;;
invalid) echo '{' > "$2" ;;
*) echo '{"Results":[{"Target":"synthetic","Vulnerabilities":[{"Severity":"LOW"},{"Severity":"CRITICAL","VulnerabilityID":"DEMO-1","PkgName":"synthetic"}]}]}' > "$2" ;;
esac
`,
				{ mode: 0o700 },
			);
			vi.stubEnv("PATH", `${bin}:/usr/bin:/bin`);
			vi.stubEnv("SQL_PASSWORD", "not-a-real-password");
			const ticket = await api.inject({
				method: "POST",
				url: "/api/scan",
				payload: { repoUrl },
			});
			expect(ticket.statusCode).toBe(202);
			await worker.once(signal);
			const result = (
				await api.inject(`/api/scan/${ticket.json().scanId}?limit=1`)
			).json();
			if (code) {
				expect(result).toMatchObject({
					status: "Failed",
					error: { code },
					criticalCount: 0,
				});
				expect(result.error.message).not.toContain("untrusted diagnostic");
			} else {
				expect(result).toMatchObject({
					source: "repository",
					status: "Finished",
					metrics: { processed: 2 },
					attempt: 1,
					processed: 2,
					progressPercent: 100,
					scannerVersion: "0.77.0",
					commitSha: "0123456789012345678901234567890123456789",
					criticalCount: 1,
					criticalVulnerabilities: [{ vulnerabilityId: "DEMO-1" }],
				});
			}
			expect(await readdir(dir)).toEqual([]);
		} finally {
			vi.unstubAllEnvs();
			await rm(bin, { recursive: true, force: true });
		}
	},
);

it("aborts a running clone and leaves no workspace on shutdown", async () => {
	const bin = await mkdtemp(join(tmpdir(), "guardian-stop-"));
	const stop = new AbortController();
	try {
		await writeFile(
			join(bin, "git"),
			'#!/bin/sh\ntouch "$(dirname "$0")/started"\nsleep 30 &\nwait\n',
			{ mode: 0o700 },
		);
		vi.stubEnv("PATH", `${bin}:/usr/bin:/bin`);
		const ticket = await api.inject({
			method: "POST",
			url: "/api/scan",
			payload: { repoUrl },
		});
		const work = worker.once(stop.signal);
		try {
			await vi.waitFor(
				async () => expect(await readdir(bin)).toContain("started"),
				{ timeout: 2000 },
			);
		} finally {
			stop.abort();
			await work;
		}
		expect(await readdir(dir)).toEqual([]);
		expect((await store.get(ticket.json().scanId))?.status).toBe("Scanning");
	} finally {
		vi.unstubAllEnvs();
		await rm(bin, { recursive: true, force: true });
	}
});

it("rejects a low-space upload before writing or queueing", async () => {
	const guard = vi
		.spyOn(storage, "requireSpace")
		.mockRejectedValueOnce(
			Object.assign(new Error("synthetic disk pressure"), { code: "ENOSPC" }),
		);
	try {
		const payload = '{"Results":[]}';
		const response = await upload(payload);
		expect(response.statusCode).toBe(507);
		expect(guard).toHaveBeenCalledWith(dir, Buffer.byteLength(payload));
		expect(await readdir(dir)).toEqual([]);
		expect(await store.claim()).toBeUndefined();
	} finally {
		guard.mockRestore();
	}
});

it("sweeps only expired managed paths and never follows checkout symlinks", async () => {
	const isolated = await mkdtemp(join(tmpdir(), "guardian-sweep-"));
	try {
		const id = randomUUID();
		const attempt = join(isolated, `${id}-${randomUUID()}`);
		const partial = join(isolated, `${id}.part`);
		const other = join(isolated, "not-a-job");
		const recent = join(isolated, randomUUID());
		await mkdir(attempt);
		await mkdir(other);
		await symlink(other, join(attempt, "link"));
		await writeFile(partial, "");
		await writeFile(recent, "");
		for (const path of [attempt, partial, other]) await utimes(path, 1, 1);
		await new Worker(store, isolated, api.log).sweep();
		expect((await readdir(isolated)).sort()).toEqual(
			[basename(recent), basename(other)].sort(),
		);
	} finally {
		await rm(isolated, { recursive: true, force: true });
	}
});

it("resolves late and absent targets across REST, search and GraphQL without leaking indexes", async () => {
	const item = {
		Severity: "CRITICAL",
		VulnerabilityID: "DEMO-ID",
		PkgName: "synthetic",
	};
	const response = await upload(
		JSON.stringify({
			Results: [
				{ Vulnerabilities: Array(251).fill(item), Target: "after-batch" },
				{ Target: "no-matches", Vulnerabilities: [{ Severity: "LOW" }] },
				{ Vulnerabilities: [item] },
				{ Target: "last-result", Vulnerabilities: [item] },
			],
		}),
	);
	expect(response.statusCode).toBe(202);
	const { scanId } = response.json();
	await worker.once(signal);
	const base = `/api/scan/${scanId}`;
	const search = (await api.inject(`${base}?limit=1&q=after-batch`)).json();
	expect(search.criticalCount).toBe(251);
	const page = (await api.inject(`${base}?offset=250&limit=3`)).json();
	expect(
		page.criticalVulnerabilities.map((row: { target: string }) => row.target),
	).toEqual(["after-batch", "", "last-result"]);
	expect(page.criticalVulnerabilities[0]).not.toHaveProperty("resultIndex");
	const graph = await api.inject({
		method: "POST",
		url: "/graphql",
		payload: {
			query:
				"query($id:ID!,$q:String!){scan(scanId:$id,limit:1,q:$q){criticalCount criticalVulnerabilities{target}}}",
			variables: { id: scanId, q: "last-result" },
		},
	});
	expect(graph.json().data.scan).toEqual({
		criticalCount: 1,
		criticalVulnerabilities: [{ target: "last-result" }],
	});
});
