import type { DemoSample } from "./samples";
import { DOCS_GET_STARTED, DOCS_WEB_UI } from "./samples";

const LABEL = { malicious: "Malicious", benign: "Likely benign", unknown: "No verdict" } as const;

export function DemoBanner() {
  return (
    <div className="demo-banner" role="note">
      <strong>Live demo.</strong> These reports were produced by SecBox from the sample files below. Nothing is
      uploaded and no file is analysed here.{" "}
      <a href={DOCS_GET_STARTED} target="_top">
        Run SecBox on your own files →
      </a>
    </div>
  );
}

export function SamplePicker(props: { samples: DemoSample[]; selected: string; onSelect: (id: string) => void }) {
  return (
    <div className="samples" role="radiogroup" aria-label="Demo sample">
      {props.samples.map((s) => {
        const v = s.report.verdict;
        const on = s.id === props.selected;
        return (
          <button
            key={s.id}
            type="button"
            role="radio"
            aria-checked={on}
            className={`sample ${on ? "sample-on" : ""}`}
            onClick={() => props.onSelect(s.id)}
          >
            <span className="sample-top">
              <span className="sample-kind">{s.kind}</span>
              <span className={`chip chip-${v.label === "malicious" ? "bad" : v.label === "benign" ? "good" : "neutral"}`}>
                {LABEL[v.label]}
              </span>
            </span>
            <span className="sample-title mono">{s.title}</span>
            <span className="sample-blurb">{s.blurb}</span>
          </button>
        );
      })}
    </div>
  );
}

export function RunLocallyCard() {
  return (
    <section className="card runlocal">
      <h2 className="runlocal-title">Scan your own files</h2>
      <p className="muted">
        SecBox runs on your computer, so your files never leave it. Clone the repository, install, and open the same
        interface at <span className="mono">localhost:8765</span>.
      </p>
      <div className="runlocal-actions">
        <a className="btn btn-primary" href={DOCS_GET_STARTED} target="_top">
          Get started
        </a>
        <a className="btn" href={DOCS_WEB_UI} target="_top">
          About this interface
        </a>
      </div>
    </section>
  );
}
