import { spawn } from "node:child_process";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { isRepositoryUrl } from "./repository.js";
import { requireSpace } from "./storage.js";

export class ScannerError extends Error {
	constructor(public code: "CLONE_FAILED" | "TRIVY_FAILED" | "ENOSPC") {
		super(
			code === "CLONE_FAILED"
				? "Unable to clone public GitHub repository"
				: "Trivy could not generate a report",
		);
	}
}

// Run outside the checkout. Do not pass database credentials, Git configuration,
// user tokens or repository-controlled settings to either executable.
async function run(
	command: "git" | "trivy",
	args: string[],
	cwd: string,
	signal: AbortSignal,
	metadata = false,
) {
	signal.throwIfAborted();
	const error = command === "git" ? "CLONE_FAILED" : "TRIVY_FAILED";
	const child = spawn(command, args, {
		cwd,
		detached: true,
		stdio: ["ignore", "pipe", "pipe"],
		env: {
			PATH: process.env.PATH,
			HOME: cwd,
			TMPDIR: cwd,
			LC_ALL: "C",
			GIT_TERMINAL_PROMPT: "0",
			GIT_CONFIG_NOSYSTEM: "1",
			GIT_ALLOW_PROTOCOL: "https",
			GOMAXPROCS: "1",
			GOMEMLIMIT: "90MiB",
		},
	});
	const kill = () => {
		// POSIX process group includes git-remote-https and other helpers.
		if (!child.pid) return;
		try {
			process.kill(-child.pid, "SIGKILL");
		} catch {
			/* already exited */
		}
	};
	signal.addEventListener("abort", kill, { once: true });
	try {
		// Only metadata commands return text. Never retain report or clone output.
		let output = "";
		child.stdout.on("data", (chunk: Buffer) => {
			if (metadata && output.length < 1024)
				output += chunk.toString("utf8", 0, 1024 - output.length);
		});
		let full = false;
		let tail = "";
		child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
			const text = tail + chunk;
			full ||= /no space left on device/i.test(text);
			tail = text.slice(-32);
		});
		const status = await new Promise<number | null>((resolve) => {
			child.once("error", () => resolve(null));
			child.once("close", resolve);
		});
		signal.throwIfAborted();
		if (status !== 0) throw new ScannerError(full ? "ENOSPC" : error);
		return output.trim();
	} finally {
		signal.removeEventListener("abort", kill);
	}
}

export async function scanRepository(
	url: string,
	cwd: string,
	signal: AbortSignal,
	onCheckout: (commitSha: string, scannerVersion: string) => Promise<void>,
) {
	if (!isRepositoryUrl(url)) throw new ScannerError("CLONE_FAILED");
	await run(
		"git",
		[
			"-c",
			"http.followRedirects=false",
			"clone",
			"--depth=1",
			"--single-branch",
			"--no-tags",
			"--",
			url,
			"checkout",
		],
		cwd,
		signal,
	);
	const commit = await run(
		"git",
		["-C", "checkout", "rev-parse", "--verify", "HEAD"],
		cwd,
		signal,
		true,
	);
	if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(commit))
		throw new ScannerError("CLONE_FAILED");
	const version = await run("trivy", ["--version"], cwd, signal, true);
	const scannerVersion = /^Version:\s*(\d+\.\d+\.\d+)\b/m.exec(version)?.[1];
	if (!scannerVersion) throw new ScannerError("TRIVY_FAILED");
	await onCheckout(commit, scannerVersion);
	await requireSpace(cwd);
	if (process.env.TRIVY_CACHE_DIR) {
		await mkdir(process.env.TRIVY_CACHE_DIR, { recursive: true, mode: 0o700 });
		await requireSpace(process.env.TRIVY_CACHE_DIR);
	}
	await run(
		"trivy",
		[
			"fs",
			"--scanners",
			"vuln",
			"--offline-scan",
			"--parallel",
			"1",
			"--disable-telemetry",
			"--cache-dir",
			process.env.TRIVY_CACHE_DIR || join(cwd, "cache"),
			"--format",
			"json",
			"--output",
			"report.json",
			"checkout",
		],
		cwd,
		signal,
	);
}
