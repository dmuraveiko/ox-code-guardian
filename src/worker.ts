import { execFile } from "node:child_process";
import { lstat, mkdir, opendir, rm, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import type { FastifyBaseLogger } from "fastify";
import { generate } from "../scripts/generate.js";
import type { Store } from "./db.js";
import { ScannerError, scanRepository } from "./scanner.js";
import { requireSpace } from "./storage.js";
import { processReport } from "./stream.js";

// Node's recursive rm queues every child in a directory at once.
// Delegate tree removal to the POSIX utility; never follow checkout symlinks.
const removeTree = promisify(execFile);
async function cleanup(path: string, tree: boolean) {
	if (tree)
		await removeTree("/bin/rm", ["-rf", "--", path], {
			env: {},
			maxBuffer: 16384,
			timeout: 30_000,
		});
	else await rm(path, { force: true });
}

export function failure(error: unknown) {
	const code = (error as NodeJS.ErrnoException)?.code;
	if (code === "ENOSPC" || code === "53100")
		return { code: "DISK_FULL", message: "Storage capacity exceeded" };
	if (error instanceof ScannerError)
		return { code: error.code, message: error.message };
	if (error instanceof Error && error.name === "TimeoutError")
		return { code: "TIMEOUT", message: "Processing time limit exceeded" };
	if (code === "ENOENT")
		return { code: "MISSING_REPORT", message: "Report file unavailable" };
	return {
		code: "PROCESSING_FAILED",
		message: "Unable to process report. Check the Trivy JSON format.",
	};
}

export class Worker {
	constructor(
		private store: Store,
		private dir: string,
		private log: FastifyBaseLogger,
	) {}
	async once(stop: AbortSignal) {
		const job = await this.store.claim(async (id) => {
			try {
				await cleanup(resolve(this.dir, id), false);
			} catch {
				this.log.warn({ id }, "Exhausted upload cleanup deferred to sweeper");
			}
		});
		if (!job) return false;
		const { scanId: id, lease, source } = job;
		const workspace = resolve(
			this.dir,
			source === "upload" ? id : `${id}-${lease}`,
		);
		const path =
			source === "repository" ? join(workspace, "report.json") : workspace;
		const start = performance.now();
		const lost = new AbortController();
		const signal = AbortSignal.any([
			stop,
			lost.signal,
			AbortSignal.timeout(30 * 60_000),
		]);
		let peakRss = process.memoryUsage.rss();
		const sample = setInterval(() => {
			peakRss = Math.max(peakRss, process.memoryUsage.rss());
		}, 100);
		let renewing = false;
		const heartbeat = setInterval(async () => {
			if (signal.aborted || renewing) return;
			renewing = true;
			try {
				if (!(await this.store.heartbeat(id, lease))) lost.abort();
			} catch {
				lost.abort();
			} finally {
				renewing = false;
			}
		}, 15_000);
		let terminal = false;
		let removed = false;
		const cleanupAttempt = async () => {
			try {
				await cleanup(workspace, source === "repository");
				removed = true;
			} catch {
				this.log.warn({ id }, "Cleanup deferred to sweeper");
			}
		};
		try {
			if (source === "repository") {
				await requireSpace(this.dir);
				await mkdir(workspace, { mode: 0o700 });
				await this.store.progress(id, lease, { stage: "Cloning" });
				await scanRepository(
					job.repoUrl,
					workspace,
					signal,
					(commitSha, scannerVersion) =>
						this.store.progress(id, lease, {
							stage: "RunningTrivy",
							commitSha,
							scannerVersion,
						}),
				);
			}
			if (source === "demo") {
				await requireSpace(this.dir, 1024 ** 2);
				await generate(path, 1, 1);
			}
			const { size: bytes } = await stat(path);
			await this.store.progress(id, lease, {
				stage: "ParsingReport",
				processed: 0,
				progressPercent: 0,
			});
			const { processed, criticalCount } = await processReport(
				path,
				async (batch) => {
					signal.throwIfAborted();
					await this.store.append(id, lease, batch);
				},
				signal,
				{
					fromCli: source === "repository",
					onTargets: async (targets) => {
						signal.throwIfAborted();
						await this.store.targets(id, lease, targets);
					},
					onProgress: (consumed, processed) =>
						this.store.progress(id, lease, {
							processed,
							progressPercent: Math.min(
								99,
								Math.floor((consumed * 100) / bytes),
							),
						}),
				},
			);
			signal.throwIfAborted();
			const metrics = {
				bytes,
				processed,
				durationMs: Math.round(performance.now() - start),
				peakRss: Math.max(peakRss, process.memoryUsage.rss()),
			};
			// Uploads are the only non-regenerable input; keep them until commit.
			if (source !== "upload") {
				await this.store.progress(id, lease, {
					stage: "CleaningUp",
					processed,
					progressPercent: 100,
				});
				await cleanupAttempt();
				signal.throwIfAborted();
			}
			await this.store.finish(id, lease, metrics);
			terminal = true;
			this.log.info({ id, ...metrics, criticalCount }, "Report processed");
		} catch (error) {
			if (!stop.aborted && !lost.signal.aborted) {
				const { code, message } = failure(
					signal.aborted ? signal.reason : error,
				);
				this.log.warn({ id, code }, "Report failed");
				await this.store.fail(id, lease, code, message);
				terminal = true;
			}
		} finally {
			clearInterval(sample);
			clearInterval(heartbeat);
			if (!removed && (terminal || source !== "upload")) await cleanupAttempt();
		}
		return true;
	}
	async sweep() {
		for await (const { name } of await opendir(this.dir)) {
			const id = name.slice(0, 36);
			const suffix = name.slice(36);
			const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
			const attempt = suffix.startsWith("-") && uuid.test(suffix.slice(1));
			if (!uuid.test(id) || !(attempt || !suffix || suffix === ".part"))
				continue;
			const path = join(this.dir, name);
			const info = await lstat(path).catch(() => undefined);
			if (!info || Date.now() - info.mtimeMs < 3600000) continue;
			const scan = await this.store.get(id);
			if (scan && scan.status !== "Failed" && scan.status !== "Finished")
				continue;
			if (info.isDirectory() && !attempt) continue;
			try {
				await cleanup(resolve(path), attempt && info.isDirectory());
			} catch {
				this.log.warn({ id }, "Unable to sweep expired workspace");
			}
		}
	}
	async run(stop: AbortSignal) {
		let nextSweep = 0;
		while (!stop.aborted) {
			try {
				if (Date.now() > nextSweep) {
					nextSweep = Date.now() + 600000;
					await this.sweep();
				}
				if (await this.once(stop)) continue;
			} catch {
				this.log.error("Worker cycle failed, retrying");
			}
			await delay(500, undefined, { signal: stop }).catch(() => {});
		}
	}
}
