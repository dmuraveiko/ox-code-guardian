import { createWriteStream } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { setTimeout as delay } from "node:timers/promises";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { generate } from "../scripts/generate.js";
import {
	type IndexedFinding,
	processReport,
	type ReportTarget,
} from "../src/stream.js";

let dir: string;
let path: string;

beforeEach(async () => {
	dir = await mkdtemp(join(tmpdir(), "stream-test-"));
	path = join(dir, "report.json");
});
afterEach(() => rm(dir, { recursive: true, force: true }));

const row = { Severity: "CRITICAL", VulnerabilityID: "ID-1", PkgName: "🍤" };

it("projects exact direct fields across one-byte chunks including split UTF-8", async () => {
	const report = {
		Results: [
			{ Target: "first", Vulnerabilities: [row, { ...row, Severity: "HIGH" }] },
			{ Target: "skip", Vulnerabilities: [{ Severity: "LOW" }] },
			{
				Extra: { Vulnerabilities: [row], Target: "ignored" },
				Vulnerabilities: [{ ...row, Extra: { Severity: "LOW" }, Title: 'a"b' }],
				Target: "other 🍤",
			},
			{ Vulnerabilities: [row] },
			{ Target: "empty" },
			{ Vulnerabilities: null },
		],
		Vulnerabilities: [row],
	};
	await writeFile(path, JSON.stringify(report));
	const rows: IndexedFinding[] = [];
	const targets: ReportTarget[] = [];
	const summary = await processReport(
		path,
		async (batch) => {
			rows.push(...batch);
		},
		undefined,
		{
			chunkSize: 1,
			onTargets: async (batch) => {
				targets.push(...batch);
			},
		},
	);
	expect(summary).toEqual({ processed: 5, criticalCount: 3 });
	expect(targets).toEqual([
		{ resultIndex: 0, target: "first" },
		{ resultIndex: 2, target: "other 🍤" },
		{ resultIndex: 3, target: "" },
	]);
	const first = {
		title: "",
		resultIndex: 0,
		severity: "CRITICAL",
		packageName: "🍤",
		installedVersion: "",
		fixedVersion: "",
		vulnerabilityId: "ID-1",
	};
	expect(rows).toEqual([
		first,
		{ ...first, resultIndex: 2, title: 'a"b' },
		{ ...first, resultIndex: 3 },
	]);
});

it.each([null, []])("accepts empty Results %j", async (Results) => {
	await writeFile(path, JSON.stringify({ Results }));
	const write = vi.fn();
	expect(await processReport(path, write)).toEqual({
		processed: 0,
		criticalCount: 0,
	});
	expect(write).not.toHaveBeenCalled();
});

it.each([
	"{}",
	'{"Results":[{}]',
	'{"Results":[],"extra":"x',
	'{"Results":[]}{}',
	'{"Results":{}}',
	'{"Results":[true]}',
	'{"Results":[{"Vulnerabilities":123}]}',
	'{"Results":[],"Results":[]}',
	'{"Results":null,"Results":[]}',
	'{"Results":[{"Target":"one","Target":"two"}]}',
	JSON.stringify({
		Results: [{ Vulnerabilities: [{ ...row, Title: "x".repeat(8193) }] }],
	}),
])("rejects malformed or unsupported input %#", async (input) => {
	await writeFile(path, input);
	await expect(processReport(path, vi.fn())).rejects.toThrow();
});

it("discards huge ignored values and respects the byte cap before the row cap", async () => {
	const large = { ...row, Title: "😃".repeat(4000) };
	await writeFile(
		path,
		JSON.stringify({
			Results: [
				{
					Description: "x".repeat(2 ** 20),
					Vulnerabilities: Array(100).fill(large),
				},
			],
		}),
	);
	const batches: number[] = [];
	await processReport(path, async (batch) => {
		batches.push(batch.length);
		expect(
			batch.reduce(
				(sum, item) => sum + Buffer.byteLength(JSON.stringify(item)),
				0,
			),
		).toBeLessThanOrEqual(512 * 1024);
	});
	expect(batches.length).toBeGreaterThan(1);
});

it("awaits a slow sink and preserves every row even at 100% critical", async () => {
	await generate(path, 1, 100);
	let busy = false;
	const batches: number[] = [];
	const summary = await processReport(path, async (batch) => {
		expect(busy).toBe(false);
		busy = true;
		batches.push(batch.length);
		await delay(5);
		busy = false;
	});
	expect(batches).toEqual([250, 250, 250, 250, 24]);
	expect(summary).toEqual({ processed: 1024, criticalCount: 1024 });
});

it("stops on cancellation", async () => {
	await generate(path, 1, 100);
	const controller = new AbortController();
	const write = vi.fn(async () => {
		controller.abort();
	});
	await expect(processReport(path, write, controller.signal)).rejects.toThrow();
	expect(write).toHaveBeenCalledTimes(1);
});

it("propagates sink failure and stops writing", async () => {
	await generate(path, 1, 100);
	const write = vi.fn(async () => {
		throw new Error("storage full");
	});
	await expect(processReport(path, write)).rejects.toThrow("storage full");
	expect(write).toHaveBeenCalledTimes(1);
});

it("accepts omitted Results only for CLI output with Trivy metadata", async () => {
	await writeFile(path, '{"SchemaVersion":2,"ArtifactType":"filesystem"}');
	await expect(processReport(path, vi.fn())).rejects.toThrow();
	await expect(
		processReport(path, vi.fn(), undefined, { chunkSize: 1, fromCli: true }),
	).resolves.toEqual({ processed: 0, criticalCount: 0 });
	await writeFile(path, "{}");
	await expect(
		processReport(path, vi.fn(), undefined, { chunkSize: 1, fromCli: true }),
	).rejects.toThrow();
});

it("reports consumed bytes and completed records even without critical batches", async () => {
	await generate(path, 1, 0);
	let time = 0;
	const clock = vi
		.spyOn(performance, "now")
		.mockImplementation(() => (time += 500));
	try {
		let bytes = 0;
		let count = 0;
		const write = vi.fn();
		const result = await processReport(path, write, undefined, {
			onProgress: async (consumed, processed) => {
				expect(consumed).toBeGreaterThan(bytes);
				expect(processed).toBeGreaterThanOrEqual(count);
				bytes = consumed;
				count = processed;
			},
		});
		expect(count).toBeGreaterThan(0);
		expect(count).toBeLessThanOrEqual(result.processed);
		expect(write).not.toHaveBeenCalled();
	} finally {
		clock.mockRestore();
	}
});

it("streams a multi-MiB synthetic result before its trailing Target token", async () => {
	const count = 8192;
	function* fixture() {
		yield '{"Results":[{"Vulnerabilities":[';
		const record = JSON.stringify({ ...row, Description: "x".repeat(1024) });
		for (let i = 0; i < count; i++) yield (i ? "," : "") + record;
		yield '],"Target":"synthetic/late.lock"}]}';
	}
	await pipeline(fixture(), createWriteStream(path));
	let written = 0;
	let targets = 0;
	const summary = await processReport(
		path,
		async (batch) => {
			expect(batch.length).toBeLessThanOrEqual(250);
			expect(batch.every((f) => f.resultIndex === 0 && !("target" in f))).toBe(
				true,
			);
			written += batch.length;
		},
		undefined,
		{
			onTargets: async (batch) => {
				expect(written).toBe(count);
				expect(batch).toEqual([
					{ resultIndex: 0, target: "synthetic/late.lock" },
				]);
				targets += batch.length;
			},
		},
	);
	expect(summary).toEqual({ processed: count, criticalCount: count });
	expect(targets).toBe(1);
});

async function manyTargets(count: number, target: string) {
	function* fixture() {
		yield '{"Results":[';
		const record = JSON.stringify(row);
		for (let i = 0; i < count; i++) {
			if (i) yield ",";
			yield `{"Vulnerabilities":[${record}],"Target":`;
			yield JSON.stringify(target + i);
			yield "}";
		}
		yield "]}";
	}
	await pipeline(fixture(), createWriteStream(path));
}

it.each([
	[501, 0],
	[100, 8000],
])(
	"bounds and awaits target batches (%i synthetic targets of width %i)",
	async (count, width) => {
		const prefix = "x".repeat(width);
		await manyTargets(count, prefix);
		let seen = 0;
		let batches = 0;
		let busy = false;
		await processReport(
			path,
			async () => {
				expect(busy).toBe(false);
			},
			undefined,
			{
				onTargets: async (batch) => {
					expect(busy).toBe(false);
					busy = true;
					expect(batch.length).toBeLessThanOrEqual(250);
					expect(
						batch.reduce((n, t) => n + Buffer.byteLength(JSON.stringify(t)), 0),
					).toBeLessThanOrEqual(512 * 1024);
					await delay(1);
					for (const t of batch) {
						expect(t.resultIndex).toBe(seen);
						expect(t.target).toBe(prefix + seen);
						seen++;
					}
					batches++;
					busy = false;
				},
			},
		);
		expect(seen).toBe(count);
		expect(batches).toBeGreaterThan(1);
	},
);

it("stops both sinks after an abort from the first target batch", async () => {
	await manyTargets(800, "synthetic");
	const controller = new AbortController();
	const write = vi.fn(async () => {});
	const onTargets = vi.fn(async () => {
		controller.abort();
	});
	await expect(
		processReport(path, write, controller.signal, { onTargets }),
	).rejects.toThrow();
	expect(write).toHaveBeenCalledTimes(1);
	expect(onTargets).toHaveBeenCalledTimes(1);
});

it("propagates target sink failure during final flush", async () => {
	await manyTargets(1, "synthetic");
	await expect(
		processReport(path, async () => {}, undefined, {
			onTargets: async () => {
				throw new Error("target write failed");
			},
		}),
	).rejects.toThrow("target write failed");
});
