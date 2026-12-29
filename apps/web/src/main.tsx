import { createRoot } from "react-dom/client";
import { useState } from "react";
import {
  QueryClient,
  QueryClientProvider,
  useMutation,
  useQuery,
} from "@tanstack/react-query";
import {
  ArrowRight,
  BookOpen,
  ChevronRight,
  FileJson,
  FlaskConical,
  GitBranch,
  History,
  LoaderCircle,
  ShieldCheck,
  Upload,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import "@fontsource-variable/jetbrains-mono/index.css";
import "./style.css";
import { history, pending, start, sourceLabel } from "./api";
import { Report, Status } from "./Report";

const client = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
});

const modes = [
  {
    source: "repository",
    label: "Repository",
    Icon: GitBranch,
    action: "Start",
    hint: "Enter a public GitHub repository URL to clone and scan with Trivy.",
  },
  {
    source: "upload",
    label: "Upload JSON",
    Icon: Upload,
    action: "Process report",
    hint: "Test the parser with an existing Trivy JSON report. The URL is a label only.",
  },
  {
    source: "demo",
    label: "Demo",
    Icon: FlaskConical,
    action: "Run demo",
    hint: "Preview the dashboard with synthetic data. The URL is a label only. No code is fetched or scanned.",
  },
] as const;

function NewReport({ select }: { select: (id: string) => void }) {
  const [mode, setMode] = useState<(typeof modes)[number]>(modes[0]);
  const { source } = mode;
  const upload = source === "upload";
  const [file, setFile] = useState<File>();
  const mutation = useMutation({
    mutationFn: start,
    onSuccess: ({ scanId }) => {
      select(scanId);
      void client.invalidateQueries({ queryKey: ["history"] });
    },
  });
  return (
    <section className="card composer">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          const repoUrl = String(
            new FormData(event.currentTarget).get("repoUrl"),
          ).trim();
          if (source === "upload") {
            if (file) mutation.mutate({ source, repoUrl, file });
          } else mutation.mutate({ source, repoUrl });
        }}
      >
        <fieldset disabled={mutation.isPending}>
          <div className="flex items-center justify-between flex-wrap gap-3 mb-4">
            <h2>
              {source === "repository"
                ? "Scan a repository"
                : upload
                  ? "Test a report"
                  : "Synthetic demo"}
            </h2>
            <div className="switch" role="group" aria-label="Report source">
              {modes.map((option) => (
                <button
                  key={option.source}
                  type="button"
                  aria-pressed={mode === option}
                  onClick={() => {
                    if (mode === option) return;
                    setMode(option);
                    setFile(undefined);
                    mutation.reset();
                  }}
                >
                  <option.Icon />
                  {option.label}
                </button>
              ))}
            </div>
          </div>
          <div className="fields">
            <label className="input">
              <GitBranch />
              <input
                name="repoUrl"
                required
                type="url"
                aria-label="GitHub repository URL"
                placeholder="https://github.com/owner/repository"
                key={source === "repository" ? "target" : "label"}
                defaultValue={
                  source === "repository"
                    ? ""
                    : "https://github.com/OWASP/NodeGoat"
                }
              />
            </label>
            {upload && (
              <label className="input">
                <FileJson />
                <input
                  type="file"
                  required
                  accept=".json,application/json"
                  aria-label="Trivy JSON report"
                  onChange={(event) => setFile(event.target.files?.[0])}
                />
              </label>
            )}
            <button
              type="submit"
              className="primary"
              disabled={upload && !file}
            >
              {mutation.isPending ? (
                <>
                  <LoaderCircle className="animate-spin" />
                  {upload ? "Uploading…" : "Submitting…"}
                </>
              ) : (
                <>
                  {mode.action}
                  <ArrowRight />
                </>
              )}
            </button>
          </div>
          <p className="hint mt-3">{mode.hint}</p>
        </fieldset>
        {mutation.error && <p role="alert">{mutation.error.message}</p>}
      </form>
    </section>
  );
}

function App() {
  const [selected, select] = useState<string>();
  const recent = useQuery({
    queryKey: ["history"],
    queryFn: ({ signal }) => history(signal),
    refetchInterval: ({ state }) => (state.data?.some(pending) ? 2000 : false),
  });
  const id = selected ?? recent.data?.[0]?.scanId;
  return (
    <>
      <header>
        <div className="wrap flex items-center justify-between">
          <div className="brand">
            <ShieldCheck />
            Code Guardian
          </div>
          <a href="/docs/">
            <BookOpen />
            API docs
          </a>
        </div>
      </header>
      <main className="wrap">
        <div className="intro">
          <div className="eyebrow">TRIVY REPORTS</div>
          <h1>Critical vulnerabilities</h1>
          <p>Review affected packages and the versions that fix them.</p>
        </div>
        <NewReport select={select} />
        <div className="workspace">
          <aside className="card">
            <h2 className="heading">
              <History />
              Recent reports
            </h2>
            {recent.error && (
              <p role="alert">
                History unavailable.{" "}
                <button onClick={() => recent.refetch()}>Retry</button>
              </p>
            )}
            {recent.isPending && <p className="pad hint">Loading reports…</p>}
            {recent.data?.length === 0 && (
              <p className="pad hint">Your latest reports will appear here.</p>
            )}
            <div className="history">
              {recent.data?.map((scan) => (
                <button
                  key={scan.scanId}
                  aria-pressed={id === scan.scanId}
                  onClick={() => select(scan.scanId)}
                >
                  <span className="flex items-center gap-2">
                    <b className="truncate" title={scan.repoUrl}>
                      {scan.repoUrl.replace(/^https:\/\/github.com\//i, "")}
                    </b>
                    <ChevronRight className="ml-auto shrink-0" />
                  </span>
                  <span className="hint">{sourceLabel[scan.source]}</span>
                  <span className="flex justify-between items-center gap-2">
                    <Status status={scan.status} />
                    <time dateTime={scan.createdAt}>
                      {new Date(scan.createdAt).toLocaleString("en-US", {
                        month: "short",
                        day: "numeric",
                        hour: "2-digit",
                        minute: "2-digit",
                        hour12: false,
                      })}
                    </time>
                  </span>
                </button>
              ))}
            </div>
          </aside>
          {id ? (
            <Report key={id} id={id} />
          ) : (
            <section className="card empty">
              <div className="illustration">
                <FileJson />
              </div>
              <h2>No report selected</h2>
              <p className="hint">
                Start a scan, upload a Trivy report or run a demo.
              </p>
            </section>
          )}
        </div>
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <App />
  </QueryClientProvider>,
);
