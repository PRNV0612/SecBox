import { useState, type ReactNode } from "react";
import { ENTROPY_PACKED } from "../format";

export function Card(props: { title?: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${props.className ?? ""}`}>
      {(props.title || props.aside) && (
        <header className="card-head">
          {props.title && <h2>{props.title}</h2>}
          {props.aside}
        </header>
      )}
      {props.children}
    </section>
  );
}

export type Tone = "bad" | "warn" | "good" | "info" | "neutral";

export function Chip(props: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`chip chip-${props.tone ?? "neutral"}`} title={props.title}>
      {props.children}
    </span>
  );
}

export function Facts(props: { items: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {props.items.map(([k, v]) => (
        <div key={k} className="fact">
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function EntropyBar({ value }: { value: number }) {
  const pct = Math.max(0, Math.min(100, (value / 8) * 100));
  const tone = value >= ENTROPY_PACKED ? "bad" : value >= 6.5 ? "warn" : "good";
  return (
    <div className="ebar" role="img" aria-label={`entropy ${value.toFixed(2)} of 8`}>
      <div className="ebar-track">
        <div className={`ebar-fill tone-${tone}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="ebar-num">{value.toFixed(2)}</span>
    </div>
  );
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="copy"
      aria-label={`Copy ${label}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        } catch {
          /* clipboard blocked: ignore */
        }
      }}
    >
      {done ? "Copied" : "Copy"}
    </button>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function TextList(props: { items: string[]; mono?: boolean; max?: number }) {
  const [all, setAll] = useState(false);
  const max = props.max ?? 40;
  const shown = all ? props.items : props.items.slice(0, max);
  return (
    <>
      <ul className={`textlist ${props.mono ? "mono" : ""}`}>
        {shown.map((s, i) => (
          <li key={`${i}-${s}`}>{s}</li>
        ))}
      </ul>
      {props.items.length > max && (
        <button type="button" className="linkbtn" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${props.items.length}`}
        </button>
      )}
    </>
  );
}
