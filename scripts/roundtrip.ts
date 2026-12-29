import assert from "node:assert/strict";
import { openAsBlob } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { expectedCounts, generate } from "./generate.js";

const mib = Number(process.argv[2] ?? 500);
const percent = Number(process.argv[3] ?? 1);
const url = `http://127.0.0.1:${process.env.GUARDIAN_PORT ?? 3088}/api`;
const dir = await mkdtemp(join(tmpdir(), "guardian-roundtrip-"));
const file = join(dir, "fixture.json");
const signal = AbortSignal.timeout(1800000);
try {
	await generate(file, mib, percent, process.argv[4] === "--target-last");
	const expected = expectedCounts(mib, percent);
	const response = await fetch(
		`${url}/reports?repoUrl=https://github.com/example/synthetic`,
		{
			method: "POST",
			body: await openAsBlob(file, { type: "application/json" }),
			signal,
		},
	);
	assert.equal(response.status, 202);
	const endpoint = `${url}/scan/${(await response.json()).scanId}`;
	for (;;) {
		const res = await fetch(`${endpoint}?limit=1`, { signal });
		assert.equal(res.status, 200);
		const job = await res.json();
		assert.notEqual(job.status, "Failed", job.error?.message);
		if (job.status === "Finished") {
			assert.equal(job.metrics.processed, expected.processed);
			assert.equal(job.criticalCount, expected.criticalCount);
			if (expected.criticalCount)
				assert.equal(
					job.criticalVulnerabilities[0].target,
					"demo/package-lock.json",
				);
			console.log(job.metrics);
			break;
		}
		await delay(1100);
	}
	const result = await fetch(endpoint, { signal });
	assert.equal(result.status, 200);
	assert.ok(result.body);
	let count = 0;
	let targets = 0;
	let carry = "";
	let targetCarry = "";
	const targetMarker = '"target":"demo/package-lock.json"';
	// Count complete synthetic records even if a marker crosses two TCP chunks.
	const marker = '"severity":"CRITICAL"';
	for await (const chunk of result.body) {
		const part = Buffer.from(chunk).toString();
		const targetText = targetCarry + part;
		targets += targetText.split(targetMarker).length - 1;
		targetCarry = targetText.slice(1 - targetMarker.length);
		const text = carry + part;
		count += text.split(marker).length - 1;
		carry = text.slice(1 - marker.length);
		await delay(10);
	}
	assert.equal(count, expected.criticalCount);
	assert.equal(targets, expected.criticalCount);
	assert.ok(carry.endsWith("]}"));
	console.log("Round trip passed", expected);
} finally {
	await rm(dir, { recursive: true, force: true });
}
