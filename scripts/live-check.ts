import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { isRepositoryUrl } from "../src/repository.js";

// Explicit opt-in only. Limit polling to one row; never return finding contents.
export async function checkRepository(address: string, repoUrl: string) {
	assert.ok(
		isRepositoryUrl(repoUrl),
		"Provide a public GitHub URL for your own fork",
	);
	const endpoint = `http://${address}/api/scan`;
	const signal = AbortSignal.timeout(31 * 60_000);
	const start = performance.now();
	const ticket = await fetch(endpoint, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ repoUrl }),
		signal,
	});
	assert.equal(ticket.status, 202);
	const { scanId, status } = await ticket.json();
	assert.equal(status, "Queued");
	const acceptedMs = Math.round(performance.now() - start);
	for (;;) {
		const response = await fetch(`${endpoint}/${scanId}?limit=1`, { signal });
		assert.equal(response.status, 200);
		const job = await response.json();
		assert.equal(job.source, "repository");
		assert.notEqual(job.status, "Failed", job.error?.code);
		if (job.status === "Finished") {
			assert.equal(job.progressPercent, 100);
			assert.match(job.commitSha, /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
			assert.match(job.scannerVersion, /^\d+\.\d+\.\d+$/);
			assert.equal(job.attempt, 1);
			assert.equal(
				job.criticalVulnerabilities.length,
				Math.min(1, job.criticalCount),
			);
			if (job.criticalCount)
				assert.equal(job.criticalVulnerabilities[0].severity, "CRITICAL");
			return {
				acceptedMs,
				commitSha: job.commitSha,
				scannerVersion: job.scannerVersion,
				workerMs: job.metrics.durationMs,
				nodeRssBytes: job.metrics.peakRss,
			};
		}
		await delay(1000, undefined, { signal });
	}
}
