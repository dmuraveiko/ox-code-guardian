import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	PostgreSqlContainer,
	type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { expectedCounts, generate } from "../scripts/generate.js";
import { LeaseLostError, Store } from "../src/db.js";
import type { IndexedFinding } from "../src/stream.js";

let postgres: StartedPostgreSqlContainer;
let store: Store;
let admin: Pool;
const repo = "https://github.com/example/demo";
const metrics = {
	bytes: 5368709120,
	processed: 200,
	durationMs: 120,
	peakRss: 4096,
};
const finding: IndexedFinding = {
	vulnerabilityId: "TEST-1",
	packageName: "Widget",
	installedVersion: "1",
	fixedVersion: "2",
	severity: "CRITICAL",
	resultIndex: 0,
	title: "Sample finding",
};
const target = { resultIndex: 0, target: "lockfile" };
function published(
	{ resultIndex: _, ...row }: IndexedFinding,
	target = "lockfile",
) {
	return { ...row, target };
}

beforeAll(async () => {
	postgres = await new PostgreSqlContainer("postgres:17-alpine").start();
	const url = postgres.getConnectionUri();
	store = new Store(url);
	admin = new Pool({ connectionString: url });
	await Promise.all([store.init(), store.init()]);
	await store.ping();
}, 120000);

beforeEach(async () => {
	await admin.query("truncate scans cascade");
});

afterAll(async () => {
	await store?.close();
	await admin?.end();
	await postgres?.stop();
}, 30000);

async function start() {
	const id = randomUUID();
	await store.enqueue(id, repo, "upload");
	const job = await store.claim();
	if (!job) throw Error("Expected a job");
	return job;
}

it("upgrades the legacy source constraint without converting queued demos", async () => {
	const active = await start();
	const finished = await start();
	await store.finish(finished.scanId, finished.lease, metrics);
	await admin.query(`alter table scans drop constraint scans_source_v2,
		drop column attempt, drop column progress,
		add check (source in ('demo', 'upload'))`);
	const id = randomUUID();
	await store.enqueue(id, repo, "demo");
	await Promise.all([store.init(), store.init()]);
	expect(await store.get(id)).toMatchObject({
		status: "Queued",
		source: "demo",
		attempt: 0,
	});
	expect(await store.get(active.scanId)).toMatchObject({
		attempt: 1,
		status: "Scanning",
	});
	expect(await store.get(finished.scanId)).toMatchObject({
		attempt: 1,
		status: "Finished",
		processed: metrics.processed,
		progressPercent: 100,
	});
	expect(await store.enqueue(randomUUID(), repo, "repository")).toBe(true);
	await expect(
		admin.query("update scans set source = 'invalid'"),
	).rejects.toMatchObject({ code: "23514" });
});

it("keeps historical targets readable without rewriting legacy findings", async () => {
	const { scanId: id, lease } = await start();
	await admin.query(`drop table scan_targets;
		alter table findings drop column result_index, alter column target set not null`);
	await admin.query(
		`insert into findings (scan_id,"vulnerabilityId","packageName","installedVersion","fixedVersion",severity,title,target)
		values ($1,'TEST-1','Widget','1','2','CRITICAL','Sample finding','old.lock')`,
		[id],
	);
	await admin.query("update scans set critical_count=1 where id=$1", [id]);
	await store.finish(id, lease, metrics);
	await Promise.all([store.init(), store.init()]);
	expect(await store.findings(id, 0, 1, "OLD.lock")).toEqual([
		published(finding, "old.lock"),
	]);
	expect(await store.get(id, "old.lock")).toMatchObject({ criticalCount: 1 });
	const next = await start();
	await store.targets(next.scanId, next.lease, [target]);
	await store.append(next.scanId, next.lease, [finding]);
	await store.finish(next.scanId, next.lease, metrics);
	expect(await store.findings(next.scanId, 0, 1)).toEqual([published(finding)]);
});

it("resolves targets scoped to scan and result, including late and absent targets", async () => {
	const { scanId: id, lease } = await start();
	const other = await start();
	await store.targets(other.scanId, other.lease, [
		{ ...target, target: "other.lock" },
	]);
	await store.append(other.scanId, other.lease, [finding]);
	await store.finish(other.scanId, other.lease, metrics);
	const late = { ...finding, resultIndex: 4 };
	await store.targets(id, lease, [target]);
	await store.append(id, lease, [
		finding,
		late,
		late,
		{ ...finding, resultIndex: 5 },
	]);
	await store.targets(id, lease, [{ resultIndex: 4, target: "late.lock" }]);
	await store.finish(id, lease, metrics);
	expect(await store.findings(id, 0, 4)).toEqual([
		published(finding),
		published(late, "late.lock"),
		published(late, "late.lock"),
		published(finding, ""),
	]);
	expect(await store.get(id, "late.lock")).toMatchObject({ criticalCount: 2 });
	expect(await store.findings(id, 0, 4, "other.lock")).toEqual([]);
	expect(await store.findings(other.scanId, 0, 1)).toEqual([
		published(finding, "other.lock"),
	]);
	let count = 0;
	for await (const row of store.streamFindings(id, "late.lock")) {
		expect(row).toEqual(published(late, "late.lock"));
		count++;
	}
	expect(count).toBe(2);
	const { rows } = await admin.query(
		`select
		(select count(*)::int from scan_targets where scan_id=$1) as targets,
		(select count(target)::int from findings where scan_id=$1) as inline`,
		[id],
	);
	expect(rows[0]).toEqual({ targets: 2, inline: 0 });
});

it("merges lease-owned progress and persists the final repository revision", async () => {
	const id = randomUUID();
	await store.enqueue(id, repo, "repository");
	const job = await store.claim();
	if (!job) throw Error("Expected repository job");
	const provenance = { commitSha: "a".repeat(40), scannerVersion: "0.77.0" };
	await store.progress(id, job.lease, { stage: "RunningTrivy", ...provenance });
	await store.progress(id, job.lease, {
		stage: "ParsingReport",
		processed: 75,
		progressPercent: 37,
	});
	expect((await store.list())[0]).toMatchObject({
		stage: "ParsingReport",
		processed: 75,
		progressPercent: 37,
		...provenance,
	});
	await store.finish(id, job.lease, metrics);
	await expect(
		store.progress(id, job.lease, { stage: "late" }),
	).rejects.toThrow(LeaseLostError);
	expect(await store.get(id)).toMatchObject({
		stage: "Finished",
		progressPercent: 100,
		processed: metrics.processed,
		...provenance,
	});
});

it("backs off expired claims without blocking fresh work and stops after three attempts", async () => {
	const first = await start();
	const id = first.scanId;
	const expire = (seconds: number) =>
		admin.query(
			"update scans set expires_at=now()-$2 * interval '1 second' where id=$1",
			[id, seconds],
		);
	await store.progress(id, first.lease, {
		stage: "ParsingReport",
		processed: 100,
		progressPercent: 50,
	});
	await expire(1);
	expect(await store.get(id)).toMatchObject({ attempt: 1, stage: "RetryWait" });
	await expect(
		store.progress(id, first.lease, { processed: 500 }),
	).rejects.toThrow(LeaseLostError);
	expect(await store.claim()).toBeUndefined();
	const fresh = await start();
	expect(fresh.scanId).not.toBe(id);
	await store.finish(fresh.scanId, fresh.lease, metrics);
	await expire(6);
	expect(await store.claim()).toMatchObject({ scanId: id });
	expect(await store.get(id)).toMatchObject({
		attempt: 2,
		processed: null,
		progressPercent: null,
	});
	await expire(6);
	expect(await store.claim()).toBeUndefined();
	await expire(11);
	const third = await store.claim();
	if (!third) throw Error("Missing final claim");
	await store.targets(id, third.lease, [target]);
	await store.append(id, third.lease, [finding]);
	await expire(1);
	const cleanup = vi.fn(async (scanId: string) => {
		expect((await store.get(scanId))?.status).toBe("Failed");
	});
	expect(
		await Promise.all([store.claim(cleanup), store.claim(cleanup)]),
	).toEqual([undefined, undefined]);
	expect(cleanup).toHaveBeenCalledExactlyOnceWith(id);
	expect(await store.get(id)).toMatchObject({
		status: "Failed",
		attempt: 3,
		error: { code: "RETRY_EXHAUSTED" },
		criticalCount: 0,
	});
	expect(
		(
			await admin.query(
				"select count(*)::int as n from findings where scan_id=$1",
				[id],
			)
		).rows[0].n,
	).toBe(0);
	expect(
		(await admin.query("select count(*)::int as n from scan_targets")).rows[0]
			.n,
	).toBe(0);
	expect(await store.claim()).toBeUndefined();
});

it("atomically admits at most 100 active jobs under concurrent submissions", async () => {
	const accepted = await Promise.all(
		Array.from({ length: 105 }, () =>
			store.enqueue(randomUUID(), repo, "demo"),
		),
	);
	expect(accepted.filter(Boolean)).toHaveLength(100);
	expect(await store.list()).toHaveLength(50);
	const job = await store.claim();
	if (!job) throw Error("Expected a job");
	expect(await store.enqueue(randomUUID(), repo, "demo")).toBe(false);
	await store.finish(job.scanId, job.lease, metrics);
	expect(await store.enqueue(randomUUID(), repo, "demo")).toBe(true);
});

it("only grants one lease for each job across concurrent workers", async () => {
	const id = randomUUID();
	expect(await store.get(id)).toBeUndefined();
	await store.enqueue(id, repo, "demo");
	expect(await store.get(id)).toMatchObject({ scanId: id, status: "Queued" });
	const jobs = await Promise.all(
		Array.from({ length: 10 }, () => store.claim()),
	);
	expect(jobs.filter(Boolean)).toEqual([
		{ scanId: id, repoUrl: repo, source: "demo", lease: expect.any(String) },
	]);
});

it("publishes the whole report atomically and pages deterministically", async () => {
	const { scanId: id, lease } = await start();
	const rows = Array.from({ length: 150 }, (_, i) => ({
		...finding,
		vulnerabilityId: `TEST-${i}`,
	}));
	rows[143] = { ...finding, packageName: "Unique%_package" };
	await store.append(id, lease, rows.slice(0, 100));
	await store.append(id, lease, rows.slice(100));
	await store.targets(id, lease, [target]);
	expect(await store.get(id)).toMatchObject({
		status: "Scanning",
		criticalCount: 0,
	});
	expect(await store.findings(id, 0, 50)).toEqual([]);
	await store.finish(id, lease, metrics);
	expect(await store.get(id)).toMatchObject({
		status: "Finished",
		criticalCount: 150,
		metrics,
	});
	expect(await store.findings(id, 60, 8)).toEqual(
		rows.slice(60, 68).map((row) => published(row)),
	);
	expect(await store.get(id, "uNique")).toMatchObject({ criticalCount: 1 });
	expect(await store.findings(id, 0, 100, "%_")).toEqual([
		published(rows[143]),
	]);
	expect(await store.findings(id, 0, 100, "' OR 1=1")).toEqual([]);
	let count = 0;
	for await (const row of store.streamFindings(id))
		expect(row).toEqual(published(rows[count++]));
	expect(count).toBe(rows.length);
	expect(await store.heartbeat(id, lease)).toBe(false);
	await expect(store.fail(id, lease, "ERR", "stale")).rejects.toThrow(
		LeaseLostError,
	);
});

it("reclaims expired leases, drops partial rows and fences stale writers", async () => {
	const { scanId: id, lease } = await start();
	expect(await store.heartbeat(id, lease)).toBe(true);
	await store.targets(id, lease, [target]);
	await store.append(id, lease, [finding]);
	await admin.query(
		"update scans set expires_at=now()-interval '1 minute' where id=$1",
		[id],
	);
	expect(await store.heartbeat(id, lease)).toBe(false);
	const retry = await store.claim();
	if (!retry) throw Error("Expected a retry");
	expect(retry.scanId).toBe(id);
	expect(retry.lease).not.toBe(lease);
	await expect(store.targets(id, lease, [target])).rejects.toThrow(
		LeaseLostError,
	);
	await expect(store.append(id, lease, [finding])).rejects.toThrow(
		LeaseLostError,
	);
	await expect(store.finish(id, lease, metrics)).rejects.toThrow(
		LeaseLostError,
	);
	await expect(store.fail(id, lease, "ERR", "late failure")).rejects.toThrow(
		LeaseLostError,
	);
	const replacement = { ...finding, packageName: "Retry" };
	await store.targets(id, retry.lease, [
		{ ...target, target: "replaced.lock" },
	]);
	await store.append(id, retry.lease, [replacement]);
	await store.finish(id, retry.lease, metrics);
	expect(await store.findings(id, 0, 10)).toEqual([
		published(replacement, "replaced.lock"),
	]);
	expect(await store.get(id)).toMatchObject({ criticalCount: 1 });
});

it("rolls back invalid batches and removes partial results on failure", async () => {
	const { scanId: id, lease } = await start();
	await store.targets(id, lease, [target]);
	await store.append(id, lease, [finding]);
	await expect(
		store.append(id, lease, [finding, { ...finding, severity: "HIGH" }]),
	).rejects.toThrow();
	const { rows } = await admin.query(
		"select critical_count from scans where id=$1",
		[id],
	);
	expect(rows).toEqual([{ critical_count: 1 }]);
	await store.fail(id, lease, "INVALID_REPORT", "Malformed report");
	expect(await store.get(id)).toMatchObject({
		status: "Failed",
		criticalCount: 0,
		error: { code: "INVALID_REPORT", message: "Malformed report" },
	});
	expect(
		(await admin.query("select count(*)::int as n from findings")).rows[0].n,
	).toBe(0);
	expect(
		(await admin.query("select count(*)::int as n from scan_targets")).rows[0]
			.n,
	).toBe(0);
	expect(await store.claim()).toBeUndefined();
});

it("replays an upload exactly once after SIGKILL between committed batches", async () => {
	const dir = await mkdtemp(join(tmpdir(), "guardian-recovery-"));
	const id = randomUUID();
	const path = join(dir, id);
	const expected = expectedCounts(1, 100);
	const gate = await admin.connect();
	const launch = () => {
		const child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
			env: {
				PATH: process.env.PATH,
				MODE: "worker",
				DATABASE_URL: postgres.getConnectionUri(),
				REPORT_DIR: dir,
			},
			stdio: "ignore",
		});
		const closed = once(child, "close");
		return async (signal: NodeJS.Signals) => {
			child.kill(signal);
			return closed;
		};
	};
	try {
		await generate(path, 1, 100);
		await store.enqueue(id, repo, "upload");
		// Hold the second append so SIGKILL cannot race a fast completion.
		await gate.query("select pg_advisory_lock(98123)");
		await gate.query(`create function pause_append() returns trigger language plpgsql as $$
			begin
				perform pg_advisory_xact_lock(98123);
				return new;
			end $$;
			create trigger pause_append before update of critical_count on scans
			for each row when (old.critical_count > 0 and new.critical_count > old.critical_count)
			execute function pause_append()`);
		const stop = launch();
		try {
			await vi.waitFor(
				async () => {
					const { rows } = await admin.query(
						"select critical_count from scans where id=$1",
						[id],
					);
					expect(rows[0].critical_count).toBeGreaterThan(0);
				},
				{ timeout: 10000 },
			);
			expect(await store.get(id)).toMatchObject({
				attempt: 1,
				status: "Scanning",
				criticalCount: 0,
			});
		} finally {
			const [, signal] = await stop("SIGKILL");
			expect(signal).toBe("SIGKILL");
		}
		await gate.query("select pg_advisory_unlock(98123)");
		expect((await stat(path)).size).toBeGreaterThan(0);
		// Advance the lease timestamp rather than sleeping through 65 seconds.
		await admin.query(
			"update scans set expires_at=now()-interval '1 minute' where id=$1",
			[id],
		);
		const shutdown = launch();
		try {
			await vi.waitFor(
				async () => {
					expect(await store.get(id)).toMatchObject({
						status: "Finished",
						attempt: 2,
						...expected,
					});
					await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
				},
				{ timeout: 10000 },
			);
			const { rows } = await admin.query(
				'select count(*)::int as total, count(distinct "vulnerabilityId")::int as unique_ids from findings where scan_id=$1',
				[id],
			);
			expect(rows[0]).toEqual({
				total: expected.criticalCount,
				unique_ids: expected.criticalCount,
			});
			expect((await store.findings(id, 0, 1))[0].target).toBe(
				"demo/package-lock.json",
			);
		} finally {
			await shutdown("SIGTERM");
		}
	} finally {
		gate.release(true);
		await admin.query(
			"drop trigger if exists pause_append on scans; drop function if exists pause_append()",
		);
		await rm(dir, { recursive: true, force: true });
	}
}, 30000);
