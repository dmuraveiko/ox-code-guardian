import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Provenance, ScanProgress } from "./ScanProgress";
import {
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  LoaderCircle,
  Search,
} from "lucide-react";
import {
  details,
  pageSize,
  pending,
  sourceLabel,
  type Scan,
  type Finding,
} from "./api";

export function Status({ status }: { status: Scan["status"] }) {
  return <span className={`status ${status}`}>{status}</span>;
}

function size(bytes: number) {
  return bytes < 1024
    ? `${bytes} B`
    : bytes < 1024 ** 2
      ? `${(bytes / 1024).toFixed(1)} KiB`
      : `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
}

function Diagnostics({ metrics }: { metrics: NonNullable<Scan["metrics"]> }) {
  const values = [
    ["Report size", size(metrics.bytes)],
    ["Processed", metrics.processed.toLocaleString()],
    ["Duration", `${(metrics.durationMs / 1000).toFixed(2)} s`],
    ["Node peak RSS", size(metrics.peakRss)],
  ];
  return (
    <dl>
      {values.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Row({ finding }: { finding: Finding }) {
  const {
    vulnerabilityId,
    packageName,
    installedVersion,
    fixedVersion,
    target,
    title,
  } = finding;
  return (
    <details>
      <summary className="columns">
        <span className="vuln">{vulnerabilityId}</span>
        <strong>{packageName}</strong>
        <span className="mono">{installedVersion}</span>
        <span className="mono fix-version">{fixedVersion || "—"}</span>
        <ChevronRight />
      </summary>
      <div className="detail">
        {title && <strong>{title}</strong>}
        <p>
          Target <code>{target || "Unknown"}</code>
        </p>
        <p>
          Installed <code>{installedVersion}</code> · Fixed{" "}
          <code>{fixedVersion || "No fix listed"}</code>
        </p>
        {/^CVE-\d{4}-\d{4,}$/.test(vulnerabilityId) && (
          <a
            target="_blank"
            rel="noreferrer"
            href={`https://nvd.nist.gov/vuln/detail/${vulnerabilityId}`}
          >
            View on NVD
            <ExternalLink />
          </a>
        )}
      </div>
    </details>
  );
}

export function Report({ id }: { id: string }) {
  const [offset, setOffset] = useState(0);
  const [q, setQ] = useState("");
  const report = useQuery({
    queryKey: ["scan", id, offset, q],
    queryFn: ({ signal }) => details(id, q, offset, signal),
    refetchInterval: ({ state }) =>
      state.data && pending(state.data) ? 2000 : false,
  });
  const scan = report.data;
  if (report.error)
    return (
      <section className="card pad">
        <p role="alert">
          {report.error.message}{" "}
          <button onClick={() => report.refetch()}>Retry</button>
        </p>
      </section>
    );
  if (!scan)
    return (
      <section className="card empty" role="status">
        <LoaderCircle className="animate-spin" />
        Loading report…
      </section>
    );
  const rows = scan.criticalVulnerabilities ?? [];
  return (
    <section className="card result">
      <div className="pad">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2>{scan.repoUrl.replace(/^https:\/\/github.com\//i, "")}</h2>
          <Status status={scan.status} />
        </div>
        <p className="hint mt-2">
          {sourceLabel[scan.source]} · <code>{scan.scanId}</code>
        </p>
        <Provenance scan={scan} />
      </div>
      {pending(scan) && <ScanProgress scan={scan} />}
      {scan.status === "Failed" && (
        <p role="alert">
          {scan.error?.message || "Report processing failed."}{" "}
          {scan.error?.code}
        </p>
      )}
      {scan.status === "Finished" && (
        <>
          {scan.metrics && <Diagnostics metrics={scan.metrics} />}
          {scan.source === "repository" && scan.metrics && (
            <p className="hint mx-6 mt-2">
              Sampled worker RSS excludes Git and Trivy.
            </p>
          )}
          <div className="pad flex flex-wrap items-center justify-between gap-3">
            <h2>
              Critical findings{" "}
              <span className="count">
                {scan.criticalCount.toLocaleString()}
              </span>
            </h2>
            <form
              className="input search"
              role="search"
              onSubmit={(event) => {
                event.preventDefault();
                setOffset(0);
                setQ(String(new FormData(event.currentTarget).get("q")).trim());
              }}
            >
              <input
                type="search"
                aria-label="Search findings"
                name="q"
                defaultValue={q}
                placeholder="Search findings"
              />
              <button type="submit" aria-label="Search">
                <Search />
              </button>
            </form>
          </div>
          {rows.length ? (
            <>
              <div className="columns labels">
                <span>Vulnerability</span>
                <span>Package</span>
                <span>Installed</span>
                <span>Fixed</span>
              </div>
              {rows.map((finding, index) => (
                <Row key={index} finding={finding} />
              ))}
              <div className="paging">
                {offset + 1}–{offset + rows.length} of{" "}
                {scan.criticalCount.toLocaleString()}
                <button
                  aria-label="Previous page"
                  disabled={offset === 0}
                  onClick={() => setOffset(offset - pageSize)}
                >
                  <ChevronLeft />
                </button>
                <button
                  aria-label="Next page"
                  disabled={offset + rows.length >= scan.criticalCount}
                  onClick={() => setOffset(offset + pageSize)}
                >
                  <ChevronRight />
                </button>
              </div>
            </>
          ) : (
            <p className="hint pad">
              {q
                ? "No matching findings."
                : "No critical findings in this report."}
            </p>
          )}
        </>
      )}
    </section>
  );
}
