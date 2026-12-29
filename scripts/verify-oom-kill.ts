import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const exec = promisify(execFile);
const docker = async (...args: string[]) =>
	(
		await exec("docker", args, { timeout: 30_000, maxBuffer: 4096 })
	).stdout.trim();

// Negative control: never allocate outside this disposable cgroup. The shell
// verifies actual kernel limits before replacing itself with the Node probe.
const id = await docker(
	"create",
	"--pull=never",
	"--network=none",
	"--memory=64m",
	"--memory-swap=64m",
	"--read-only",
	"--cap-drop=ALL",
	"--security-opt=no-new-privileges",
	"--user=node",
	"--label=guardian.test=synthetic-oom",
	"--entrypoint=sh",
	"node:24-bookworm-slim",
	"-ec",
	`cd /sys/fs/cgroup
	test "$(cat memory.max)" = 67108864
	test "$(cat memory.swap.max)" = 0
	exec node -e 'console.log("synthetic:96MiB"); Buffer.alloc(96 * 1024 ** 2, 1)'`,
);
assert.match(id, /^[a-f0-9]{64}$/);
try {
	await docker("start", id);
	const exit = await docker("wait", id);
	const killed = await docker("inspect", "-f", "{{.State.OOMKilled}}", id);
	assert.equal(
		await docker("logs", id),
		"synthetic:96MiB",
		"Probe did not reach allocation",
	);
	assert.equal(exit, "137", "Expected SIGKILL from the memory controller");
	assert.equal(killed, "true", "Exit 137 alone is not proof of OOM");
} finally {
	await docker("rm", "--force", id);
}
console.log(
	"[PASS] Synthetic 96 MiB allocation in 64 MiB container: exit 137, OOMKilled=true, container removed",
);
