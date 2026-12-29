import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { pino } from "pino";
import { Store } from "./db.js";
import { ScanService } from "./service.js";
import { Worker } from "./worker.js";

const mode = process.env.MODE ?? "both";
if (!["api", "worker", "both"].includes(mode)) throw new Error("Invalid MODE");
const dir = resolve(process.env.REPORT_DIR ?? "reports");
await mkdir(dir, { recursive: true, mode: 0o700 });
const store = new Store(
	process.env.DATABASE_URL ??
		"postgres://postgres:guardian@localhost:55439/postgres",
);
await store.init();
const controller = new AbortController();
const app =
	mode === "worker"
		? undefined
		: await (await import("./api.js")).buildApi(
				new ScanService(store, dir),
				true,
			);
if (app)
	await app.listen({
		host: process.env.HOST ?? "127.0.0.1",
		port: Number(process.env.PORT ?? 3088),
	});
const work =
	mode !== "api"
		? new Worker(store, dir, app?.log ?? pino()).run(controller.signal)
		: undefined;
async function shutdown() {
	if (controller.signal.aborted) return;
	controller.abort();
	await Promise.all([app?.close(), work]);
	await store.close();
}
process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);
