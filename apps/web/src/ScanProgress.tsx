import {
  Check,
  Circle,
  GitCommitHorizontal,
  LoaderCircle,
  RotateCw,
  ShieldCheck,
} from "lucide-react";
import type { Scan } from "./api";

function commitLink({ repoUrl, commitSha }: Scan) {
  if (!commitSha || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(commitSha)) return;
  const repo = repoUrl.replace(/(?:\.git)?\/?$/i, "");
  if (
    !/^https:\/\/github\.com\/[a-z0-9-]+\/[a-z0-9_.-]+$/i.test(repo) ||
    /\/\.{1,2}$/.test(repo)
  )
    return;
  return `${repo}/commit/${commitSha}`;
}

export function Provenance({ scan }: { scan: Scan }) {
  const repository = scan.source === "repository";
  const href = repository && commitLink(scan);
  const version = repository && scan.scannerVersion;
  const retried = scan.attempt != null && scan.attempt > 1;
  if (!href && !version && !retried) return null;
  return (
    <div className="provenance hint">
      {href && (
        <a
          href={href}
          target="_blank"
          rel="noreferrer"
          title={scan.commitSha ?? undefined}
        >
          <GitCommitHorizontal /> Commit{" "}
          <code>{scan.commitSha?.slice(0, 8)}</code>
        </a>
      )}
      {version && (
        <span>
          <ShieldCheck /> Trivy <code>{version}</code>
        </span>
      )}
      {retried && (
        <span>
          <RotateCw /> Attempt {scan.attempt}
        </span>
      )}
    </div>
  );
}

const stages = [
  ["Queued", "Queue", "Waiting for a worker…"],
  ["Cloning", "Clone", "Cloning repository…"],
  ["RunningTrivy", "Trivy", "Running Trivy…"],
  ["ParsingReport", "Parse", "Processing report…"],
  ["CleaningUp", "Cleanup", "Removing temporary files…"],
] as const;

export function ScanProgress({ scan }: { scan: Scan }) {
  const steps = stages.filter(
    ([key]) =>
      scan.source === "repository" ||
      (key !== "Cloning" && key !== "RunningTrivy"),
  );
  const current = steps.findIndex(
    ([key]) => key === (scan.stage ?? scan.status),
  );
  const label =
    scan.stage === "RetryWait"
      ? "Waiting to retry…"
      : (steps[current]?.[2] ??
        (scan.source === "repository"
          ? "Scanning repository…"
          : "Processing report…"));
  const parsing = scan.stage === "ParsingReport";
  const percent = scan.progressPercent;
  return (
    <div className="scan-progress">
      {current >= 0 && (
        <ol aria-label="Scan stages">
          {steps.map(([key, name], i) => (
            <li
              key={key}
              aria-current={current === i ? "step" : undefined}
              className={i < current ? "complete" : undefined}
            >
              {i < current ? <Check /> : <Circle />}
              {name}
            </li>
          ))}
        </ol>
      )}
      <div role="status" className="flex items-center flex-wrap gap-2">
        <LoaderCircle className="motion-safe:animate-spin" />
        <strong>{label}</strong>
        {parsing && scan.processed != null && (
          <span className="hint">
            {scan.processed.toLocaleString()} processed
          </span>
        )}
        {parsing && percent != null && (
          <span className="ml-auto mono">{percent}% of report</span>
        )}
      </div>
      {parsing && percent != null && (
        <progress
          aria-label="Report bytes processed"
          value={percent}
          max={100}
        />
      )}
    </div>
  );
}
