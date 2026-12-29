import { randomUUID } from "node:crypto";
import {
	type ColumnType,
	type Generated,
	Kysely,
	PostgresDialect,
	type Selectable,
	sql,
} from "kysely";
import { Pool } from "pg";
import type { Finding, IndexedFinding, ReportTarget } from "./stream.js";

type Source = "repository" | "demo" | "upload";
const maxAttempts = 3;
type Progress = {
	stage?: string;
	processed?: number;
	progressPercent?: number;
	commitSha?: string;
	scannerVersion?: string;
};
type Metrics = {
	bytes: number;
	processed: number;
	durationMs: number;
	peakRss: number;
};
interface Scan {
	id: string;
	repo_url: string;
	source: Source;
	status: Generated<"Queued" | "Scanning" | "Finished" | "Failed">;
	created_at: Generated<Date>;
	lease: string | null;
	expires_at: Date | null;
	attempt: Generated<number>;
	progress: Progress | null;
	critical_count: Generated<number>;
	metrics: Metrics | null;
	error: { code: string; message: string } | null;
}

type Database = {
	scans: Scan;
	findings: Omit<Finding, "target"> & {
		scan_id: string;
		seq: Generated<string>;
		// pg returns bigint as a string. Only pre-migration rows have a null index.
		result_index: ColumnType<string | null, number, never>;
		target: string | null;
	};
	scan_targets: {
		scan_id: string;
		result_index: ColumnType<string, number, never>;
		target: string;
	};
};

// Keep legacy rows intact. Use the same target expression for search and output.
const target = sql<string>`coalesce(scan_targets.target, findings.target, '')`;
const fields = [
	"vulnerabilityId",
	"packageName",
	"installedVersion",
	"fixedVersion",
	"severity",
	"title",
	target.as("target"),
] as const;

export class LeaseLostError extends Error {
	constructor() {
		super("Worker no longer owns this job");
	}
}

const leaseExpired =
	sql<boolean>`status = 'Scanning' and expires_at <= now()`.as("leaseExpired");

function summary(row: Selectable<Scan> & { leaseExpired: boolean }) {
	const progress = row.progress;
	const stage =
		row.leaseExpired && row.attempt < maxAttempts
			? "RetryWait"
			: (progress?.stage ??
				(row.source === "repository" ? "Scanning" : "ParsingReport"));
	return {
		scanId: row.id,
		repoUrl: row.repo_url,
		source: row.source,
		status: row.status,
		attempt: row.attempt,
		stage: row.status === "Scanning" ? stage : row.status,
		processed: row.metrics?.processed ?? progress?.processed ?? null,
		progressPercent:
			row.status === "Finished" ? 100 : (progress?.progressPercent ?? null),
		commitSha: progress?.commitSha ?? null,
		scannerVersion: progress?.scannerVersion ?? null,
		createdAt: row.created_at.toISOString(),
		criticalCount: row.status === "Finished" ? row.critical_count : 0,
		...(row.metrics && { metrics: row.metrics }),
		...(row.error && { error: row.error }),
	};
}

export class Store {
	private readonly db: Kysely<Database>;

	constructor(url: string) {
		const pool = new Pool({
			connectionString: url,
			max: 8,
			connectionTimeoutMillis: 5000,
			lock_timeout: 30_000,
		});
		// pg discards broken idle clients and emits an error on the pool.
		// Handle that event so a database restart does not crash the API.
		pool.on("error", () => console.warn("Idle PostgreSQL connection lost"));
		this.db = new Kysely<Database>({
			dialect: new PostgresDialect({ pool }),
		});
	}

	async init() {
		await this.db.transaction().execute(async (tx) => {
			// API and worker may both start against a fresh database.
			await sql`select pg_advisory_xact_lock(45121)`.execute(tx);
			await sql`create table if not exists scans (
        id text primary key,
        repo_url text not null,
        source text not null constraint scans_source_v2 check (source in ('repository', 'demo', 'upload')),
        status text not null default 'Queued' check (status in ('Queued','Scanning','Finished','Failed')),
        created_at timestamptz not null default clock_timestamp(),
        lease uuid,
        expires_at timestamptz,
        critical_count integer not null default 0,
        metrics jsonb,
        error jsonb,
        check ((status = 'Scanning') = (lease is not null and expires_at is not null))
      )`.execute(tx);
			// Upgrade the original inline check once, preserving queued demos and uploads.
			await sql`do $migration$
        begin
          if not exists (select from pg_attribute where attrelid = 'scans'::regclass
            and attname = 'attempt' and not attisdropped) then
            alter table scans add column attempt integer not null default 1,
              add column progress jsonb;
            alter table scans alter column attempt set default 0;
            update scans set attempt = 0 where status = 'Queued';
          end if;
          if exists (select from pg_constraint where conrelid = 'scans'::regclass
            and conname = 'scans_source_check') then
            alter table scans drop constraint scans_source_check,
              add constraint scans_source_v2 check (source in ('repository', 'demo', 'upload'));
          end if;
        end $migration$`.execute(tx);
			await sql`create index if not exists scans_pending on scans (created_at)
        where status in ('Queued', 'Scanning')`.execute(tx);
			await sql`create table if not exists findings (
        scan_id text not null references scans(id) on delete cascade,
        seq bigint generated always as identity,
        "vulnerabilityId" text not null,
        "packageName" text not null,
        "installedVersion" text not null,
        "fixedVersion" text not null,
        target text,
        result_index bigint,
        title text not null,
        severity text not null check (severity = 'CRITICAL'),
        primary key (scan_id, seq)
      )`.execute(tx);
			// Metadata only: no backfill or rewrite of previous large reports.
			await sql`do $migration$
        begin
          if not exists (select from pg_attribute where attrelid = 'findings'::regclass
            and attname = 'result_index' and not attisdropped) then
            alter table findings add column result_index bigint,
              alter column target drop not null;
          end if;
        end $migration$`.execute(tx);
			// Target and finding batches can arrive in either order. Both reference
			// the scan, not one another; the lease is the write fence for both.
			await sql`create table if not exists scan_targets (
        scan_id text not null references scans(id) on delete cascade,
        result_index bigint not null,
        target text not null,
        primary key (scan_id, result_index)
      )`.execute(tx);
		});
	}

	async ping() {
		await sql`select 1`.execute(this.db);
	}

	close() {
		return this.db.destroy();
	}

	async enqueue(scanId: string, repoUrl: string, source: Source) {
		return this.db.transaction().execute(async (tx) => {
			// Serialize admission only. Workers can continue claiming jobs.
			await sql`select pg_advisory_xact_lock(45122)`.execute(tx);
			const active = await tx
				.selectFrom("scans")
				.select(sql<number>`count(*)::int`.as("n"))
				.where("status", "in", ["Queued", "Scanning"])
				.executeTakeFirstOrThrow();
			if (active.n >= 100) return false;
			await tx
				.insertInto("scans")
				.values({ id: scanId, repo_url: repoUrl, source })
				.execute();
			return true;
		});
	}

	async claim(onExhaustedUpload?: (id: string) => Promise<void>) {
		const result = await this.db.transaction().execute(async (tx) => {
			const job = await tx
				.selectFrom("scans")
				.select([
					"id as scanId",
					"repo_url as repoUrl",
					"source",
					"status",
					"attempt",
				])
				// Expired writers are fenced immediately. Wait another 5s/10s
				// before replay so one crashing job doesn't block fresh work.
				.where(
					sql<boolean>`status = 'Queued' or (status = 'Scanning' and
						expires_at + case when attempt >= ${maxAttempts} then interval '0'
							else attempt * interval '5 seconds' end <= now())`,
				)
				.orderBy("created_at")
				.forUpdate()
				.skipLocked()
				.limit(1)
				.executeTakeFirst();
			if (!job) return undefined;
			if (job.status === "Scanning") {
				// A crashed worker may have persisted a prefix. Retry from the beginning.
				await tx
					.deleteFrom("findings")
					.where("scan_id", "=", job.scanId)
					.execute();
				await tx
					.deleteFrom("scan_targets")
					.where("scan_id", "=", job.scanId)
					.execute();
				if (job.attempt >= maxAttempts) {
					await tx
						.updateTable("scans")
						.set({
							status: "Failed",
							lease: null,
							expires_at: null,
							critical_count: 0,
							error: {
								code: "RETRY_EXHAUSTED",
								message: "Worker lease expired on the final attempt",
							},
						})
						.where("id", "=", job.scanId)
						.execute();
					return { exhausted: job.source === "upload" ? job.scanId : null };
				}
			}
			const lease = randomUUID();
			await tx
				.updateTable("scans")
				.set({
					status: "Scanning",
					attempt: job.attempt + 1,
					progress: null,
					lease,
					expires_at: sql`clock_timestamp() + interval '60 seconds'`,
					critical_count: 0,
				})
				.where("id", "=", job.scanId)
				.execute();
			return {
				scanId: job.scanId,
				repoUrl: job.repoUrl,
				source: job.source,
				lease,
			};
		});
		// Never unlink the only replayable input before the terminal commit.
		if (result && "exhausted" in result) {
			if (result.exhausted) await onExhaustedUpload?.(result.exhausted);
			return undefined;
		}
		return result;
	}

	private owner(id: string, lease: string, db = this.db) {
		return db
			.updateTable("scans")
			.where("id", "=", id)
			.where("lease", "=", lease)
			.where("expires_at", ">", sql<Date>`clock_timestamp()`);
	}

	async heartbeat(id: string, lease: string) {
		const result = await this.owner(id, lease)
			.set({
				expires_at: sql`clock_timestamp() + interval '60 seconds'`,
			})
			.executeTakeFirst();
		return result.numUpdatedRows === 1n;
	}

	async progress(id: string, lease: string, patch: Progress): Promise<void> {
		await this.owner(id, lease)
			.set({
				progress: sql`coalesce(progress, '{}'::jsonb) || ${JSON.stringify(patch)}::jsonb`,
			})
			.returning("id")
			.executeTakeFirstOrThrow(() => new LeaseLostError());
	}

	async targets(id: string, lease: string, batch: ReportTarget[]) {
		if (!batch.length) return;
		await this.db.transaction().execute(async (tx) => {
			await tx
				.selectFrom("scans")
				.select("id")
				.where("id", "=", id)
				.where("lease", "=", lease)
				.where("expires_at", ">", sql<Date>`clock_timestamp()`)
				.forUpdate()
				.executeTakeFirstOrThrow(() => new LeaseLostError());
			await tx
				.insertInto("scan_targets")
				.values(
					batch.map(({ resultIndex, target }) => ({
						scan_id: id,
						result_index: resultIndex,
						target,
					})),
				)
				.execute();
		});
	}

	async append(id: string, lease: string, batch: IndexedFinding[]) {
		if (!batch.length) return;
		await this.db.transaction().execute(async (tx) => {
			// Updating the parent locks it until this batch commits. An expired
			// worker cannot race a replacement into publishing duplicate rows.
			await this.owner(id, lease, tx)
				.set({
					critical_count: sql`critical_count + ${batch.length}`,
				})
				.returning("id")
				.executeTakeFirstOrThrow(() => new LeaseLostError());
			await tx
				.insertInto("findings")
				.values(
					batch.map(({ resultIndex, ...item }) => ({
						...item,
						scan_id: id,
						result_index: resultIndex,
					})),
				)
				.execute();
		});
	}

	async finish(id: string, lease: string, metrics: Metrics) {
		await this.owner(id, lease)
			.set({ status: "Finished", lease: null, expires_at: null, metrics })
			.returning("id")
			.executeTakeFirstOrThrow(() => new LeaseLostError());
	}

	async fail(id: string, lease: string, code: string, message: string) {
		await this.db.transaction().execute(async (tx) => {
			await this.owner(id, lease, tx)
				.set({
					status: "Failed",
					lease: null,
					expires_at: null,
					critical_count: 0,
					error: { code, message },
				})
				.returning("id")
				.executeTakeFirstOrThrow(() => new LeaseLostError());
			await tx.deleteFrom("findings").where("scan_id", "=", id).execute();
			await tx.deleteFrom("scan_targets").where("scan_id", "=", id).execute();
		});
	}

	async get(id: string, q?: string) {
		const row = await this.db
			.selectFrom("scans")
			.selectAll()
			.select(leaseExpired)
			.where("id", "=", id)
			.executeTakeFirst();
		if (!row) return undefined;
		if (q && row.status === "Finished") {
			const count = await this.visible(id, q)
				.select(sql<number>`count(*)::int`.as("n"))
				.executeTakeFirstOrThrow();
			row.critical_count = count.n;
		}
		return summary(row);
	}

	async list() {
		const rows = await this.db
			.selectFrom("scans")
			.selectAll()
			.select(leaseExpired)
			.orderBy("created_at", "desc")
			.limit(50)
			.execute();
		return rows.map(summary);
	}

	private visible(id: string, q?: string) {
		const rows = this.db
			.selectFrom("findings")
			.innerJoin("scans", "scans.id", "findings.scan_id")
			.leftJoin("scan_targets", (join) =>
				join
					.onRef("scan_targets.scan_id", "=", "findings.scan_id")
					.onRef("scan_targets.result_index", "=", "findings.result_index"),
			)
			.where("findings.scan_id", "=", id)
			.where("status", "=", "Finished");
		return q
			? rows.where(
					sql<boolean>`strpos(lower(concat_ws(' ', "vulnerabilityId", "packageName", title, ${target})), lower(${q})) > 0`,
				)
			: rows;
	}

	async findings(
		id: string,
		offset: number,
		limit: number,
		q?: string,
	): Promise<Finding[]> {
		return this.visible(id, q)
			.select(fields)
			.orderBy("seq")
			.offset(offset)
			.limit(limit)
			.execute();
	}

	// Seek by index instead of repeatedly skipping the entire prefix. No
	// transaction or connection is pinned while waiting for a slow client.
	async *streamFindings(id: string, q?: string): AsyncGenerator<Finding> {
		let cursor = "0";
		for (;;) {
			const rows = await this.visible(id, q)
				.select(fields)
				.select("seq")
				.where("seq", ">", cursor)
				.orderBy("seq")
				.limit(64)
				.execute();
			for (const { seq, ...item } of rows) {
				cursor = seq;
				yield item;
			}
			if (rows.length < 64) return;
		}
	}
}
