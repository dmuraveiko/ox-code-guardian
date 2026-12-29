import assert from "node:assert/strict";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { processReport } from "../src/stream.js";
import { expectedCounts, generate } from "./generate.js";

const mib = Number(process.argv[2] ?? 500);
const criticalPercent = Number(process.argv[3] ?? 10);
const dir = await mkdtemp(join(tmpdir(), "guardian-benchmark-"));
const file = join(dir, "report.json");
const toMiB = (bytes: number) => +(bytes / 1024 ** 2).toFixed(2);

try {
	await generate(file, mib, criticalPercent);
	const { size } = await stat(file);
	const started = performance.now();
	let written = 0;
	let targetCount = 0;
	let peakHeap = process.memoryUsage().heapUsed;
	const sampler = setInterval(() => {
		peakHeap = Math.max(peakHeap, process.memoryUsage().heapUsed);
	}, 20).unref();
	const actual = await processReport(
		file,
		async (batch) => {
			assert.ok(
				batch.length <= 250 &&
					batch.every((row) => row.severity === "CRITICAL"),
			);
			written += batch.length;
		},
		undefined,
		{
			onTargets: async (targets) => {
				for (const entry of targets) {
					assert.equal(entry.resultIndex, 0);
					assert.equal(entry.target, "demo/package-lock.json");
					targetCount++;
				}
			},
		},
	);
	assert.equal(targetCount, written ? 1 : 0);
	clearInterval(sampler);
	const durationMs = Math.round(performance.now() - started);
	assert.deepEqual(actual, expectedCounts(mib, criticalPercent));
	assert.equal(written, actual.criticalCount);
	console.log(
		JSON.stringify({
			mode: "stream-to-counting-sink",
			node: process.version,
			reportBytes: size,
			criticalPercent,
			...actual,
			durationMs,
			mibPerSecond: toMiB((size * 1000) / durationMs),
			peakRssMiB: toMiB(process.resourceUsage().maxRSS * 1024),
			sampledPeakHeapMiB: toMiB(peakHeap),
		}),
	);
} finally {
	await rm(dir, { recursive: true, force: true });
}
