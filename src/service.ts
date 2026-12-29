import { randomUUID } from "node:crypto";
import { createWriteStream } from "node:fs";
import { rename, rm } from "node:fs/promises";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { z } from "zod";
import type { Store } from "./db.js";
import { isRepositoryUrl } from "./repository.js";
import { requireSpace } from "./storage.js";

export class HttpError extends Error {
	constructor(
		public statusCode: number,
		message: string,
	) {
		super(message);
	}
}

const repository = z.string().refine(isRepositoryUrl);
export const page = z.object({
	limit: z.coerce.number().int().min(1).max(100).optional(),
	offset: z.coerce.number().int().min(0).max(2147483647).default(0),
	q: z.string().max(128).default(""),
});
export const idSchema = z.uuid();
export function validate<T>(schema: z.ZodType<T>, input: unknown): T {
	const res = schema.safeParse(input);
	if (!res.success)
		throw new HttpError(
			400,
			"Invalid repository URL, scan ID or query parameters",
		);
	return res.data;
}
export class ScanService {
	private uploading = 0;
	constructor(
		public store: Store,
		readonly directory: string,
		readonly maxBytes = 6 * 1024 ** 3,
	) {}
	async submit(
		input: unknown,
		request: "repository" | "demo" | Readable = "repository",
		contentLength = 0,
	) {
		const url = validate(repository, input);
		const body = typeof request === "string" ? undefined : request;
		const source = typeof request === "string" ? request : "upload";
		const id = randomUUID();
		const path = join(this.directory, id);
		if (body && this.uploading >= 2)
			throw new HttpError(429, "Too many concurrent uploads");
		if (body) this.uploading++;
		try {
			if (body) {
				const directory = this.directory;
				await requireSpace(directory, contentLength);
				let bytes = 0;
				let nextCheck = 8 * 1024 ** 2;
				const limit = this.maxBytes;
				await pipeline(
					body.iterator({ destroyOnReturn: false }),
					async function* (chunks) {
						for await (const chunk of chunks) {
							bytes += chunk.length;
							if (bytes > limit) throw new HttpError(413, "Report too large");
							if (bytes >= nextCheck) {
								await requireSpace(
									directory,
									Math.max(0, contentLength - bytes) + chunk.length,
								);
								nextCheck = bytes + 8 * 1024 ** 2;
							}
							yield chunk;
						}
						if (!bytes) throw new HttpError(400, "Empty upload");
					},
					createWriteStream(`${path}.part`, { flags: "wx", mode: 0o600 }),
				);
				await rename(`${path}.part`, path);
			}
			if (!(await this.store.enqueue(id, url, source))) {
				if (body) await rm(path, { force: true });
				throw new HttpError(503, "Queue is full");
			}
			return { scanId: id, status: "Queued" as const };
		} catch (error) {
			// An ambiguous commit may have handed this upload to a worker. Sweep it later if the database is offline.
			if (body && (await this.store.get(id).catch(() => null)) === undefined)
				await rm(path, { force: true });
			throw error;
		} finally {
			if (body) {
				this.uploading--;
				await rm(`${path}.part`, { force: true });
			}
		}
	}
	async summary(rawId: unknown, q = "") {
		const scan = await this.store.get(validate(idSchema, rawId), q);
		if (!scan) throw new HttpError(404, "Unknown scan");
		return scan;
	}
	async result(rawId: unknown, query: unknown) {
		const { limit = 25, offset, q } = validate(page, query);
		const scan = await this.summary(rawId, q);
		return scan.status === "Finished"
			? {
					...scan,
					criticalVulnerabilities: await this.store.findings(
						scan.scanId,
						offset,
						limit,
						q,
					),
				}
			: scan;
	}
	async *stream(scan: Awaited<ReturnType<ScanService["summary"]>>, q: string) {
		yield `${JSON.stringify(scan).slice(0, -1)},"criticalVulnerabilities":[`;
		let separator = "";
		for await (const row of this.store.streamFindings(scan.scanId, q)) {
			yield separator + JSON.stringify(row);
			separator = ",";
		}
		yield "]}";
	}
}
