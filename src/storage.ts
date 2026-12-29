import { statfs } from "node:fs/promises";

// A guardrail, not a reservation: writers still handle ENOSPC after this check.
const headroom = 128 * 1024 ** 2;
export async function requireSpace(directory: string, incoming = 0) {
	const { bavail, bsize } = await statfs(directory);
	if (bavail * bsize < incoming + headroom)
		throw Object.assign(new Error("Insufficient storage"), { code: "ENOSPC" });
}
