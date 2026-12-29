import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { Readable } from "node:stream";
import rateLimit from "@fastify/rate-limit";
import serve from "@fastify/static";
import swagger from "@fastify/swagger";
import swaggerUi from "@fastify/swagger-ui";
import fastify from "fastify";
import { GraphQLError, type ValidationRule } from "graphql";
import mercurius from "mercurius";
import { Counter, collectDefaultMetrics, Registry } from "prom-client";
import { HttpError, page, type ScanService, validate } from "./service.js";

const schema = `
 type Finding {vulnerabilityId:String!, packageName:String!, installedVersion:String!, fixedVersion:String!, target:String!, title:String!, severity:String!}
 type ScanError {code:String!, message:String!}
 type Metrics {bytes:Float!, processed:Float!, durationMs:Float!, peakRss:Float!}
 type Scan {scanId:ID!, repoUrl:String!, status:String!, stage:String!, attempt:Int!, processed:Float, progressPercent:Int, commitSha:String, scannerVersion:String, createdAt:String!, source:String!, metrics:Metrics, error:ScanError, criticalCount:Int!, criticalVulnerabilities:[Finding!]}
 type Ticket {scanId:ID!,status:String!}
 type Query {scan(scanId:ID!,limit:Int=25,offset:Int=0,q:String=""):Scan!, scans:[Scan!]!}
 type Mutation {startScan(repoUrl:String!):Ticket!}
`;
const budget: ValidationRule = (ctx) => {
	let fields = 0;
	return {
		Field(node) {
			if (node.alias)
				ctx.reportError(
					new GraphQLError("Aliases disabled to bound response size"),
				);
			if (++fields === 50) ctx.reportError(new GraphQLError("Query too large"));
		},
		FragmentSpread() {
			ctx.reportError(new GraphQLError("Use inline fragments"));
		},
	};
};
const repoSchema = {
	type: "object",
	properties: {
		repoUrl: {
			type: "string",
			examples: ["https://github.com/OWASP/NodeGoat"],
		},
	},
	required: ["repoUrl"],
	additionalProperties: false,
};
export async function buildApi(service: ScanService, logger = false) {
	// Upload query strings may contain rejected, credential-bearing URLs.
	const app = fastify({
		logger,
		logController: new fastify.LogController({ disableRequestLogging: true }),
		bodyLimit: 32768,
		requestTimeout: 1800000,
	});
	const registry = new Registry();
	collectDefaultMetrics({ register: registry });
	const counter = new Counter({
		name: "guardian_requests_total",
		help: "Completed HTTP requests",
		labelNames: ["status"],
		registers: [registry],
	});
	app.addHook("onResponse", async (_, reply) => {
		counter.inc({ status: String(reply.statusCode) });
	});
	app.setErrorHandler(
		(err: Error & { statusCode?: number; code?: string }, req, reply) => {
			const status =
				err.code === "ENOSPC" || err.code === "53100"
					? 507
					: (err.statusCode ?? 500);
			if (!req.raw.complete) reply.header("Connection", "close");
			if (status >= 500)
				req.log.error({ code: err.code, status }, "Request failed");
			reply.code(status).send({
				message:
					err instanceof HttpError
						? err.message
						: status === 507
							? "Insufficient storage"
							: status >= 500
								? "Service unavailable"
								: "Invalid request",
			});
		},
	);
	await app.register(rateLimit, { max: 120, timeWindow: "1 minute" });
	await app.register(swagger, {
		openapi: {
			info: {
				title: "Code Guardian",
				version: "1.0",
				description:
					"Scan a public GitHub repository, import Trivy JSON or queue a synthetic demo.",
			},
		},
	});
	await app.register(swaggerUi, { routePrefix: "/docs" });
	await app.register(mercurius, {
		schema,
		queryDepth: 5,
		cache: false,
		validationRules: [budget],
		graphiql: false,
		resolvers: {
			Query: {
				scan: (_: unknown, args: { scanId: string }) =>
					service.result(args.scanId, args),
				scans: () => service.store.list(),
			},
			Mutation: {
				startScan: (_: unknown, args: { repoUrl: string }) =>
					service.submit(args.repoUrl),
			},
		},
	});
	app.post<{ Body: { repoUrl: string } }>(
		"/api/scan",
		{
			schema: {
				summary: "Queue a public GitHub repository scan",
				body: repoSchema,
			},
		},
		async (req, reply) => {
			return reply.code(202).send(await service.submit(req.body.repoUrl));
		},
	);
	app.post<{ Body: { repoUrl: string } }>(
		"/api/demo",
		{
			schema: {
				summary: "Queue a synthetic report (URL label only)",
				body: repoSchema,
			},
		},
		async (req, reply) => {
			return reply
				.code(202)
				.send(await service.submit(req.body.repoUrl, "demo"));
		},
	);
	await app.register(async (upload) => {
		upload.removeContentTypeParser("application/json");
		upload.addContentTypeParser("application/json", (_, stream, done) =>
			done(null, stream),
		);
		upload.post<{ Querystring: { repoUrl: string }; Body: Readable }>(
			"/api/reports",
			{
				schema: {
					summary: "Upload raw Trivy JSON (application/json; URL label only)",
					querystring: repoSchema,
				},
			},
			async (req, reply) => {
				if (!(req.body instanceof Readable))
					throw new HttpError(415, "Expected application/json");
				if (Number(req.headers["content-length"]) > service.maxBytes)
					throw new HttpError(413, "Report too large");
				return reply
					.code(202)
					.send(
						await service.submit(
							req.query.repoUrl,
							req.body,
							Number(req.headers["content-length"] ?? 0),
						),
					);
			},
		);
	});
	app.get("/api/scans", async () => service.store.list());
	app.get<{ Params: { scanId: string } }>(
		"/api/scan/:scanId",
		{
			schema: {
				summary: "Stream all results or request a bounded page",
				querystring: {
					type: "object",
					properties: {
						limit: { type: "integer", minimum: 1, maximum: 100 },
						offset: { type: "integer", minimum: 0 },
						q: { type: "string" },
					},
				},
			},
		},
		async (req, reply) => {
			const { limit, q } = validate(page, req.query);
			if (limit !== undefined || Object.hasOwn(req.query as object, "offset"))
				return service.result(req.params.scanId, req.query);
			const scan = await service.summary(req.params.scanId, q);
			if (scan.status !== "Finished") return scan;
			return reply
				.type("application/json")
				.send(Readable.from(service.stream(scan, q), { objectMode: false }));
		},
	);
	app.get("/health/live", async () => ({ ok: true }));
	app.get("/health/ready", async (_, reply) => {
		try {
			await service.store.ping();
			return { ok: true };
		} catch {
			return reply.code(503).send({ ok: false });
		}
	});
	app.get("/metrics", async (_, reply) =>
		reply.type(registry.contentType).send(await registry.metrics()),
	);
	const root = resolve("apps/web/dist");
	if (existsSync(root)) await app.register(serve, { root });
	return app;
}
