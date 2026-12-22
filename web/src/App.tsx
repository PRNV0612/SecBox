import { useEffect, useRef, useState } from "react";
import { analyzeFile, getHealth } from "./api";
import type { Health, Report } from "./types";
import { formatNumber } from "./format";
import { DropZone } from "./components/DropZone";
import { VerdictCard } from "./components/VerdictCard";
import { IdentityCard } from "./components/IdentityCard";
import { ImportsPanel, IocsPanel, JsonPanel, OverviewPanel, StructurePanel, YaraPanel } from "./components/Panels";

type TabId = "overview" | "structure" | "imports" | "iocs" | "yara" | "json";

function StatusChip(props: { ok: boolean | undefined; label: string; title: string }) {
  const state = props.ok === undefined ? "pending" : props.ok ? "ok" : "off";
  return (
    <span className={`status status-${state}`} title={props.title}>
      <span className="status-dot" aria-hidden="true" />
      {props.label}
    </span>
  );
}

export default function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>("overview");
  const abort = useRef<AbortController | null>(null);

  useEffect(() => {
    getHealth().then(setHealth, (e: Error) => setHealthError(e.message));
  }, []);

  // A file dropped anywhere outside the drop zone must not make the browser open it.
  useEffect(() => {
    const stop = (e: DragEvent) => e.preventDefault();
    window.addEventListener("dragover", stop);
    window.addEventListener("drop", stop);
    return () => {
      window.removeEventListener("dragover", stop);
      window.removeEventListener("drop", stop);
    };
  }, []);

  async function run(file: File) {
    const max = (health?.max_upload_mb ?? 64) * 1024 * 1024;
    if (file.size > max) {
      setError(`${file.name} is larger than the ${health?.max_upload_mb ?? 64} MB limit.`);
      return;
    }
    abort.current?.abort();
    const ctl = new AbortController();
    abort.current = ctl;
    setBusy(true);
    setError(null);
    try {
      const r = await analyzeFile(file, ctl.signal);
      setReport(r);
      setTab("overview");
    } catch (e) {
      if ((e as Error).name !== "AbortError") setError((e as Error).message || "Analysis failed.");
    } finally {
      if (abort.current === ctl) setBusy(false);
    }
  }

  const yaraHits = report?.yara?.length ?? 0;
  const tabs: [TabId, string][] = [
    ["overview", "Overview"],
    ["structure", "Structure"],
    ["imports", "Imports"],
    ["iocs", "Strings & IOCs"],
    ["yara", `YARA${report ? ` (${yaraHits})` : ""}`],
    ["json", "Raw JSON"],
  ];

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <svg viewBox="0 0 24 24" className="brand-mark" aria-hidden="true">
            <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" />
            <path d="m9 12 2 2 4-4" />
          </svg>
          <span className="brand-name">SecBox</span>
          <span className="brand-sub">Static analysis</span>
        </div>
        <div className="statuses">
          <StatusChip ok={health?.models.pe} label="PE model" title="Trained Windows PE classifier" />
          <StatusChip ok={health?.models.elf} label="ELF model" title="Trained Linux ELF classifier (x86-64)" />
          <StatusChip
            ok={health ? health.yara.total > 0 : undefined}
            label={health ? `${formatNumber(health.yara.total)} YARA rules` : "YARA rules"}
            title={health ? Object.entries(health.yara.sources).map(([k, v]) => `${k}: ${v}`).join(", ") : ""}
          />
          <span className="local-badge" title="The server only answers on this computer. Files are never executed or saved.">
            Local only · never executed
          </span>
        </div>
      </header>

      <main className="main">
        {healthError && (
          <div className="banner banner-error" role="alert">
            Can't reach the SecBox server: {healthError}. Is <code>python -m secbox.web</code> running?
          </div>
        )}
        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}

        {!report ? (
          <div className="hero">
            <h1>What's in this file?</h1>
            <p className="muted">
              Static triage for Windows PE and Linux ELF binaries: hashes, structure, imports, strings, YARA matches and an ML verdict.
            </p>
            <DropZone onFile={run} busy={busy} maxMb={health?.max_upload_mb} />
            {health && (!health.models.pe || !health.models.elf) && (
              <p className="muted small hero-note">
                Some trained models are missing, so those file types get a static report without an ML score. See docs/WEB_UI.md.
              </p>
            )}
          </div>
        ) : (
          <>
            <div className="summary">
              <VerdictCard report={report} />
              <div className="summary-side">
                <IdentityCard report={report} />
                <DropZone onFile={run} busy={busy} maxMb={health?.max_upload_mb} compact />
              </div>
            </div>

            <nav className="tabs" role="tablist" aria-label="Report sections">
              {tabs.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  id={`tab-${id}`}
                  aria-selected={tab === id}
                  aria-controls={`panel-${id}`}
                  className={`tab ${tab === id ? "tab-active" : ""}`}
                  onClick={() => setTab(id)}
                >
                  {label}
                </button>
              ))}
            </nav>
            <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="panel">
              {tab === "overview" && <OverviewPanel report={report} />}
              {tab === "structure" && <StructurePanel report={report} />}
              {tab === "imports" && <ImportsPanel report={report} />}
              {tab === "iocs" && <IocsPanel report={report} />}
              {tab === "yara" && <YaraPanel report={report} ruleCount={health?.yara.total} />}
              {tab === "json" && <JsonPanel report={report} />}
            </div>
          </>
        )}
      </main>
      <footer className="footer muted small">
        SecBox static analysis · results are triage signals, not proof · nothing you upload leaves this computer
      </footer>
    </div>
  );
}
