export interface Finding {
  vulnerabilityId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion?: string | null;
  title?: string;
  target: string;
  severity: "CRITICAL";
}

export interface Scan {
  scanId: string;
  repoUrl: string;
  source: "repository" | "demo" | "upload";
  status: "Queued" | "Scanning" | "Finished" | "Failed";
  stage?: string;
  attempt?: number;
  processed?: number | null;
  progressPercent?: number | null;
  commitSha?: string | null;
  scannerVersion?: string | null;
  createdAt: string;
  error?: { code: string; message: string };
  criticalCount: number;
  criticalVulnerabilities?: Finding[];
  metrics?: {
    bytes: number;
    processed: number;
    durationMs: number;
    peakRss: number;
  };
}

export const sourceLabel = {
  repository: "Repository scan",
  demo: "Synthetic demo",
  upload: "Uploaded report",
} satisfies Record<Scan["source"], string>;

export const pending = (scan: Scan) =>
  ["Queued", "Scanning"].includes(scan.status);
export const pageSize = 25;

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, init);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(
      body?.error?.message ||
        body?.message ||
        `Request failed (${response.status})`,
    );
  }
  return response.json();
}

type Submission = { repoUrl: string } & (
  { source: "repository" | "demo" } | { source: "upload"; file: File }
);

export function start(input: Submission) {
  const { repoUrl, source } = input;
  return request<Pick<Scan, "scanId" | "status">>(
    source === "upload"
      ? `/api/reports?repoUrl=${encodeURIComponent(repoUrl)}`
      : source === "demo"
        ? "/api/demo"
        : "/api/scan",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: source === "upload" ? input.file : JSON.stringify({ repoUrl }),
    },
  );
}

export function history(signal: AbortSignal) {
  return request<Scan[]>("/api/scans", { signal });
}

export function details(
  id: string,
  q: string,
  offset: number,
  signal: AbortSignal,
) {
  const params = new URLSearchParams({
    q,
    limit: String(pageSize),
    offset: String(offset),
  });
  return request<Scan>(`/api/scan/${encodeURIComponent(id)}?${params}`, {
    signal,
  });
}
