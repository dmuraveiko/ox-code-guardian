import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { statfs, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { z } from "zod";
import { expectedCounts } from "./generate.js";
import { checkRepository } from "./live-check.js";

const exec = promisify(execFile);
const MiB = 1024 ** 2;
const size = 500;
const docker = async (...args: string[]) =>
	(await exec("docker", args, { maxBuffer: 32 * 1024 })).stdout.trim();
const compose = (...args: string[]) => docker("compose", ...args);

// The limit is per service. Compare identity and restart history too: replacing
// a crashed container can reset both OOMKilled and the cgroup event counters.
async function snapshot(service: string) {
	const id = await compose("ps", "-q", service);
	assert.match(id, /^[a-f0-9]{12,64}$/, `Expected one running ${service}`);
	const state = await docker(
		"inspect",
		"-f",
		"{{.Image}} {{.State.Running}} {{.State.OOMKilled}} {{.RestartCount}} {{.State.StartedAt}}",
		id,
	);
	const [image, running, killed, restarts, started] = state.split(" ");
	assert.equal(running, "true");
	assert.equal(killed, "false");
	const limits = await docker(
		"exec",
		id,
		"sh",
		"-ec",
		`
		cd /sys/fs/cgroup
		cat memory.max memory.swap.max
		grep -E '^(oom|oom_kill) ' memory.events`,
	);
	const [memory, swap, oom, kills] = limits.split("\n");
	assert.equal(
		Number(memory),
		200 * MiB,
		`${service} must be limited to 200 MiB`,
	);
	assert.equal(swap, "0", `${service} must have swap disabled`);
	assert.match(oom, /^oom \d+$/);
	assert.match(kills, /^oom_kill \d+$/);
	return { id, image, started, restarts, oom, kills };
}

const benchmark = z.object({
	mode: z.literal("stream-to-counting-sink"),
	node: z.string(),
	reportBytes: z.number().min(size * MiB),
	criticalPercent: z.number(),
	processed: z.number(),
	criticalCount: z.number(),
	durationMs: z.number(),
	mibPerSecond: z.number(),
	peakRssMiB: z.number().positive(),
	sampledPeakHeapMiB: z.number().positive(),
});

async function parser(image: string, percent: number) {
	const metadata = await docker(
		"run",
		"--rm",
		"--network=none",
		"--memory=200m",
		"--memory-swap=200m",
		image,
		"sh",
		"-ec",
		`
		cd /app
		test "$(df -Pk /tmp | awk 'NR==2{print $4}')" -ge 716800 || { echo "Need 700 MiB free in Docker" >&2; exit 1; }
		test "$(cat /sys/fs/cgroup/memory.max)" = 209715200
		test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
		node --max-old-space-size=150 --max-semi-space-size=4 dist/scripts/benchmark.js ${size} ${percent}
		grep -qx 'oom 0' /sys/fs/cgroup/memory.events
		grep -qx 'oom_kill 0' /sys/fs/cgroup/memory.events
		test -z "$(find /tmp -name 'guardian-benchmark-*' -print -quit)"`,
	);
	// Fixed-size benchmark counters only. The report never leaves the container.
	const result = benchmark.parse(JSON.parse(metadata));
	assert.equal(result.criticalPercent, percent);
	const expected = expectedCounts(size, percent);
	assert.equal(result.processed, expected.processed);
	assert.equal(result.criticalCount, expected.criticalCount);
	console.log(
		`[PASS] synthetic parser ${percent}% critical: ${result.criticalCount}/${result.processed}, peak Node RSS ${result.peakRssMiB} MiB`,
	);
	return result;
}

const peaks = () => ({ samples: 0, current: 0, anon: 0, file: 0 });
async function sample(id: string, peak: ReturnType<typeof peaks>) {
	const data = await docker(
		"exec",
		id,
		"sh",
		"-ec",
		`
		cd /sys/fs/cgroup
		cat memory.current
		grep -E '^(anon|file) ' memory.stat`,
	);
	const counters = Object.fromEntries(
		`current ${data}`.split("\n").map((line) => line.split(" ")),
	);
	for (const key of ["current", "anon", "file"] as const) {
		const value = counters[key];
		assert.ok(Number.isFinite(Number(value)), `Missing cgroup counter: ${key}`);
		peak[key] = Math.max(peak[key], Number(value));
	}
	peak.samples++;
}

async function main() {
	const address = await compose("port", "app", "3088");
	assert.match(address, /^127\.0\.0\.1:\d+$/);
	const [app, worker] = await Promise.all([
		snapshot("app"),
		snapshot("worker"),
	]);
	const empty = async () =>
		(await docker(
			"exec",
			worker.id,
			"find",
			"/app/reports",
			"-mindepth",
			"1",
			"-printf",
			"occupied",
			"-quit",
		)) === "";
	assert.ok(await empty(), "Use an idle stack with an empty reports directory");
	const freeKiB = await docker(
		"exec",
		worker.id,
		"sh",
		"-ec",
		"df -Pk /app/reports | awk 'NR==2{print $4}'",
	);
	assert.ok(Number(freeKiB) >= 700 * 1024, "Need 700 MiB free in /app/reports");
	const fork = process.argv[2];
	if (fork) {
		for (const run of [1, 2]) {
			const cached = await docker(
				"exec",
				worker.id,
				"sh",
				"-ec",
				"if test -s /app/trivy-cache/db/trivy.db; then echo present; else echo absent; fi",
			);
			const measured = await measure(() => checkRepository(address, fork));
			console.log("Repository check", {
				run,
				cacheAtStart: cached,
				...measured,
			});
		}
		return;
	}
	const host = await statfs(tmpdir());
	assert.ok(
		host.bavail * host.bsize >= 700 * MiB,
		"Need 700 MiB free in host temp",
	);
	const parserRuns = [
		await parser(worker.image, 0),
		await parser(worker.image, 100),
	];
	const http = await measure(async () => {
		const response = await exec(
			process.execPath,
			["dist/scripts/roundtrip.js", String(size), "1", "--target-last"],
			{
				env: { ...process.env, GUARDIAN_PORT: address.split(":")[1] },
				maxBuffer: 32768,
			},
		);
		assert.ok(response.stdout.includes("Round trip passed"));
		return {
			sizeMiB: size,
			targetLast: true,
			criticalPercent: 1,
			...expectedCounts(size, 1),
		};
	});
	console.log(
		"[PASS] 500 MiB synthetic HTTP upload (Target last) → database → throttled download, cleanup, no OOM or restarts",
	);
	console.log(
		"Sampled cgroup peaks (bytes, not additive):",
		http.sampledPeakBytes,
	);
	if (process.env.OOM_REPORT) {
		const summary = {
			synthetic: true,
			limitMiB: 200,
			parserRuns,
			http,
			cleaned: true,
			oomEventsDelta: 0,
			restartsDelta: 0,
		};
		await writeFile(
			process.env.OOM_REPORT,
			`${JSON.stringify(summary, null, 2)}\n`,
			{ flag: "wx" },
		);
	}
	async function measure<T>(operation: () => Promise<T>) {
		const sampledPeakBytes = { app: peaks(), worker: peaks() };
		const started = performance.now();
		let done = false;
		const work = operation().finally(() => {
			done = true;
		});
		const monitor = async () => {
			do {
				await Promise.all([
					sample(app.id, sampledPeakBytes.app),
					sample(worker.id, sampledPeakBytes.worker),
				]);
				await delay(200);
			} while (!done);
		};
		const [data] = await Promise.all([work, monitor()]);
		const elapsedMs = Math.round(performance.now() - started);
		for (let i = 0; i < 20 && !(await empty()); i++) await delay(250);
		assert.ok(await empty(), "Temporary report not removed");
		assert.deepEqual(await snapshot("app"), app);
		assert.deepEqual(await snapshot("worker"), worker);
		return { ...data, elapsedMs, sampledPeakBytes };
	}
}

await main();
