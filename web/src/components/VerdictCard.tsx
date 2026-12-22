import type { Report } from "../types";
import { Card, Chip } from "./ui";

const LABEL_TEXT = { malicious: "Malicious", benign: "Likely benign", unknown: "No verdict" } as const;

function ScoreBar({ score }: { score: number }) {
  const pct = Math.max(0, Math.min(1, score)) * 100;
  return (
    <div className="scorebar" role="img" aria-label={`Score ${score.toFixed(3)} out of 1, threshold 0.5`}>
      <div className="scorebar-track">
        <div className="scorebar-threshold" title="Decision threshold 0.5" />
        <div className="scorebar-marker" style={{ left: `${pct}%` }} />
      </div>
      <div className="scorebar-axis">
        <span>0 · benign</span>
        <span>0.5</span>
        <span>malicious · 1</span>
      </div>
    </div>
  );
}

function pct(v: number | null) {
  return v === null || v === undefined ? "n/a" : v.toFixed(3);
}

export function VerdictCard({ report }: { report: Report }) {
  const v = report.verdict;
  return (
    <Card className={`verdict verdict-${v.label}`}>
      <div className="verdict-top">
        <div>
          <div className="verdict-kicker">Verdict</div>
          <div className="verdict-label">{LABEL_TEXT[v.label]}</div>
        </div>
        <div className="verdict-score">
          <div className="verdict-kicker">Score</div>
          <div className="verdict-num">{v.label === "unknown" ? "—" : v.score.toFixed(3)}</div>
        </div>
      </div>
      {v.label !== "unknown" && <ScoreBar score={v.score} />}
      <dl className="verdict-parts">
        <div>
          <dt>Static ML model</dt>
          <dd>{pct(v.components.static_ml)}</dd>
        </div>
        <div>
          <dt>Rule floor (YARA)</dt>
          <dd>{v.components.rule_floor ? v.components.rule_floor.toFixed(2) : "none"}</dd>
        </div>
        <div>
          <dt>Analysis time</dt>
          <dd>{report.timing_ms.static.toFixed(0)} ms</dd>
        </div>
      </dl>
      {v.reasons.length > 0 && (
        <div className="verdict-reasons">
          <span className="verdict-kicker">Why</span>
          {v.reasons.map((r) => (
            <Chip key={r} tone="bad">
              {r}
            </Chip>
          ))}
        </div>
      )}
      {report.caveats.length > 0 && (
        <ul className="caveats">
          {report.caveats.map((c) => (
            <li key={c.text} className={`caveat caveat-${c.level}`}>
              <span className="caveat-icon" aria-hidden="true">
                {c.level === "warn" ? "!" : "i"}
              </span>
              {c.text}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
