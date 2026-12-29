import { createReadStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { none } from "stream-chain/core";
import { jsonParser, type Token } from "stream-json/parser.js";

export type Finding = {
	vulnerabilityId: string;
	packageName: string;
	installedVersion: string;
	fixedVersion: string;
	target: string;
	severity: string;
	title: string;
};

// Do not retain a result's findings while waiting for its (possibly last) Target.
export type IndexedFinding = Omit<Finding, "target"> & { resultIndex: number };
export type ReportTarget = { resultIndex: number; target: string };

const fields = new Map<string, keyof Finding>([
	["VulnerabilityID", "vulnerabilityId"],
	["PkgName", "packageName"],
	["InstalledVersion", "installedVersion"],
	["FixedVersion", "fixedVersion"],
	["Severity", "severity"],
	["Title", "title"],
]);

type Scope =
	"report" | "results" | "result" | "vulnerabilities" | "item" | "ignored";

function invalid(reason: string): never {
	throw new SyntaxError(`Invalid Trivy report: ${reason}`);
}

// Only project strings on the exact Results[*].Vulnerabilities[*] path.
// Even a single Results element or a single ignored value can exceed the heap.
class Projection {
	private stack: Scope[] = [];
	private key = "";
	private target = "";
	private field: keyof Finding | undefined;
	private value = "";
	private item: Partial<Finding> = {};
	private resultIndex = -1;
	private hasCritical = false;
	private seenTarget = false;
	private seenResults = false;
	private seenSchema = false;
	private seenArtifact = false;
	processed = 0;

	private enter(array: boolean) {
		const parent = this.stack.at(-1);
		let next: Scope = "ignored";
		if (!parent) {
			if (array) invalid("expected object");
			next = "report";
		} else if (parent === "report" && this.key === "Results") {
			if (!array) invalid("expected Results array");
			next = "results";
			this.seenResults = true;
		} else if (parent === "results") {
			if (array) invalid("expected result object");
			next = "result";
			this.resultIndex++;
			this.target = "";
			this.seenTarget = false;
			this.hasCritical = false;
		} else if (parent === "result" && this.key === "Vulnerabilities") {
			if (!array) invalid("expected Vulnerabilities array");
			next = "vulnerabilities";
		} else if (parent === "vulnerabilities") {
			if (array) invalid("expected vulnerability object");
			next = "item";
			this.item = {};
		}
		this.stack.push(next);
	}

	accept(token: Token): IndexedFinding | ReportTarget | undefined {
		const scope = this.stack.at(-1);
		switch (token.name) {
			case "keyValue":
				this.key = token.value;
				if (scope === "report" && this.key === "Results" && this.seenResults)
					invalid("duplicate Results");
				if (scope === "result" && this.key === "Target") {
					if (this.seenTarget) invalid("duplicate Target");
					this.seenTarget = true;
				}
				break;
			case "startArray":
			case "startObject":
				this.enter(token.name === "startArray");
				break;
			case "endArray":
			case "endObject":
				this.stack.pop();
				if (scope === "result" && this.hasCritical)
					return { resultIndex: this.resultIndex, target: this.target };
				if (scope === "item") {
					this.processed++;
					const item = this.item;
					if (!item.severity) invalid("missing Severity");
					if (item.severity !== "CRITICAL") return;
					if (!item.vulnerabilityId || !item.packageName)
						invalid("missing ID or package");
					this.hasCritical = true;
					return {
						vulnerabilityId: item.vulnerabilityId,
						packageName: item.packageName,
						installedVersion: item.installedVersion ?? "",
						fixedVersion: item.fixedVersion ?? "",
						severity: item.severity,
						title: item.title ?? "",
						resultIndex: this.resultIndex,
					};
				}
				break;
			case "trueValue":
			case "falseValue":
			case "nullValue":
			case "startNumber":
			case "startString":
				if (scope === "results" || scope === "vulnerabilities")
					invalid("expected object");
				if (
					scope === "report" &&
					this.key === "SchemaVersion" &&
					token.name === "startNumber"
				)
					this.seenSchema = true;
				if (
					scope === "report" &&
					this.key === "ArtifactType" &&
					token.name === "startString"
				)
					this.seenArtifact = true;
				if (scope === "report" && this.key === "Results") {
					if (token.name !== "nullValue") invalid("expected Results array");
					this.seenResults = true;
				}
				if (
					scope === "result" &&
					this.key === "Vulnerabilities" &&
					token.name !== "nullValue"
				)
					invalid("expected Vulnerabilities array");
				if (token.name === "startString") {
					this.value = "";
					this.field = scope === "item" ? fields.get(this.key) : undefined;
					if (scope === "result" && this.key === "Target")
						this.field = "target";
				}
				break;
			case "stringChunk":
				if (this.field) {
					this.value += token.value;
					if (this.value.length > 8192)
						invalid("projected field exceeds 8192 characters");
				}
				break;
			case "endString":
				if (this.field === "target") this.target = this.value;
				else if (this.field) this.item[this.field] = this.value;
				break;
		}
	}

	validate(fromCli: boolean) {
		// Trivy omits Results entirely when there are no supported targets.
		const emptyCliReport = fromCli && this.seenSchema && this.seenArtifact;
		if ((!this.seenResults && !emptyCliReport) || this.stack.length)
			invalid("missing or incomplete Results");
	}
}

// Both sinks are bounded independently. Only full batches and final drains
// need an async write, even on an all-critical input.
function buffered<T>(
	write: (batch: T[]) => Promise<void>,
	signal?: AbortSignal,
) {
	let rows: T[] = [];
	let bytes = 0;
	async function flush() {
		signal?.throwIfAborted();
		if (rows.length) await write(rows);
		signal?.throwIfAborted();
		rows = [];
		bytes = 0;
	}
	return {
		flush,
		add(row: T) {
			const size = Buffer.byteLength(JSON.stringify(row));
			if (rows.length === 250 || bytes + size > 512 * 1024) {
				return flush().then(() => {
					rows.push(row);
					bytes = size;
				});
			}
			rows.push(row);
			bytes += size;
		},
	};
}

export async function processReport(
	path: string,
	write: (batch: IndexedFinding[]) => Promise<void>,
	signal?: AbortSignal,
	{
		chunkSize = 32 * 1024,
		fromCli = false,
		onProgress,
		onTargets,
	}: {
		chunkSize?: number;
		fromCli?: boolean;
		onTargets?: (batch: ReportTarget[]) => Promise<void>;
		onProgress?: (consumed: number, processed: number) => Promise<void>;
	} = {},
): Promise<{ processed: number; criticalCount: number }> {
	const projection = new Projection();
	let criticalCount = 0;
	const findings = buffered(write, signal);
	const targets = onTargets && buffered(onTargets, signal);

	// Parse synchronously per bounded chunk to avoid a Promise per token.
	// Flushable's runtime sentinel is omitted from its input type in stream-chain.
	const parser = jsonParser({
		packStrings: false,
		packNumbers: false,
		streamKeys: false,
		maxPackedLength: 8192,
		maxDepth: 128,
	});
	const tokenize = parser as (
		chunk: string | typeof none,
	) => ReturnType<typeof parser>;

	async function consume(chunk: string | typeof none) {
		const tokens = tokenize(chunk);
		if (tokens === none) return;
		for (const token of tokens.values) {
			const row = projection.accept(token);
			if (!row) continue;
			if ("target" in row) {
				const pending = targets?.add(row);
				if (pending) await pending;
			} else {
				const pending = findings.add(row);
				if (pending) await pending;
				criticalCount++;
			}
		}
	}

	await pipeline(
		createReadStream(path, { highWaterMark: chunkSize }),
		async (source: AsyncIterable<Buffer>) => {
			const decoder = new TextDecoder("utf-8", { fatal: true });
			let consumed = 0;
			let nextUpdate = performance.now() + 1000;
			for await (const chunk of source) {
				signal?.throwIfAborted();
				await consume(decoder.decode(chunk, { stream: true }));
				consumed += chunk.length;
				if (onProgress && performance.now() >= nextUpdate) {
					await onProgress(consumed, projection.processed);
					nextUpdate = performance.now() + 1000;
				}
			}
			await consume(decoder.decode());
			await consume(none);
			projection.validate(fromCli);
			await findings.flush();
			await targets?.flush();
		},
		{ signal },
	);
	return { processed: projection.processed, criticalCount };
}
