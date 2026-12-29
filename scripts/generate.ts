import { createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";

export const rowBytes = 1024;
const start = '{"SchemaVersion":2,"Results":[{';
const target = '"Target":"demo/package-lock.json"';
const vulnerabilities = '"Vulnerabilities":[';
const prefix = `${start + target},${vulnerabilities}`;
const suffix = "]}]}";

export function expectedCounts(mib: number, criticalPercent: number) {
	const processed = Math.ceil(
		(mib * 1024 * 1024 - prefix.length - suffix.length + 1) / rowBytes,
	);
	const criticalCount =
		Math.floor(processed / 100) * criticalPercent +
		Math.min(processed % 100, criticalPercent);
	return { processed, criticalCount };
}

// One unbounded result array, constant-size records and known counts. No aggregate fixture in memory.
export async function generate(
	path: string,
	mib: number,
	criticalPercent: number,
	targetLast = false,
): Promise<void> {
	if (!Number.isFinite(mib) || mib <= 0 || mib > 102400)
		throw new RangeError("Expected 0 < MiB <= 102400");
	if (
		!Number.isInteger(criticalPercent) ||
		criticalPercent < 0 ||
		criticalPercent > 100
	)
		throw new RangeError("Expected integer critical percentage from 0 to 100");

	const { processed } = expectedCounts(mib, criticalPercent);
	function* chunks() {
		yield targetLast ? start + vulnerabilities : prefix;
		let chunk = "";
		for (let i = 0; i < processed; i++) {
			const row = JSON.stringify({
				VulnerabilityID: `DEMO-${String(i + 1).padStart(6, "0")}`,
				PkgName: `example-package-${(i % 31) + 1}`,
				InstalledVersion: "1.0.0",
				FixedVersion: i % 4 ? "1.0.1" : "",
				Severity: i % 100 < criticalPercent ? "CRITICAL" : "LOW",
				Title: "Synthetic finding for report processing",
				Description: "",
			});
			chunk += `${row.slice(0, -2) + "x".repeat(rowBytes - row.length - 1)}"}`;
			if (i + 1 < processed) chunk += ",";
			if (chunk.length >= 64 * 1024) {
				yield chunk;
				chunk = "";
			}
		}
		yield chunk + (targetLast ? `],${target}}]}` : suffix);
	}
	await pipeline(
		chunks(),
		createWriteStream(path, { flags: "wx", mode: 0o600 }),
	);
}
