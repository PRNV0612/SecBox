import { useMemo } from "react";
import type { ElfInfo, PeInfo, Report, Severity } from "../types";
import { IOC_LABELS, NETWORK_IOCS, defang, formatBytes, formatNumber, humanize, peTimestamp } from "../format";
import { keyFindings } from "../findings";
import { EntropyChart } from "./EntropyChart";
import { Card, Chip, Empty, EntropyBar, Facts, TextList, type Tone } from "./ui";

/* ------------------------------------------------------------- overview */
export function OverviewPanel({ report }: { report: Report }) {
  const findings = useMemo(() => keyFindings(report), [report]);
  return (
    <div className="stack">
      <Card title="Key findings" aside={<span className="muted">{findings.length} item{findings.length === 1 ? "" : "s"}</span>}>
        {findings.length ? (
          <ul className="findings">
            {findings.map((f) => (
              <li key={f.text} className={`finding tone-${f.tone}`}>
                <span className="dot" aria-hidden="true" />
                <span className="sr-only">{f.tone === "bad" ? "High concern: " : f.tone === "warn" ? "Concern: " : "Note: "}</span>
                {f.text}
              </li>
            ))}
          </ul>
        ) : (
          <Empty>Nothing stood out in the static checks.</Empty>
        )}
      </Card>
      <Card title="Entropy">
        <EntropyChart values={report.entropy_profile.values} chunkSize={report.entropy_profile.chunk_size} fileSize={report.file.size} />
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------- structure */
const MITIGATIONS: [string, string][] = [
  ["DYNAMIC_BASE", "ASLR"],
  ["NX_COMPAT", "DEP / NX"],
  ["GUARD_CF", "Control Flow Guard"],
  ["HIGH_ENTROPY_VA", "64-bit ASLR"],
];

function PeStructure({ pe }: { pe: PeInfo }) {
  const ts = peTimestamp(pe.timestamp);
  const dll = pe.dll_characteristics ?? [];
  return (
    <div className="stack">
      <Card title="PE header">
        <Facts
          items={[
            ["Machine", pe.machine ?? "n/a"],
            ["Subsystem", pe.subsystem ?? "n/a"],
            ["Compile timestamp", <span className={ts.odd ? "text-warn" : ""} title={ts.odd ?? ""}>{ts.text}</span>],
            ["Entry section", pe.entry_section || "(none)"],
            ["Virtual size", formatBytes(pe.general?.vsize ?? 0)],
            ["Imports / exports", `${formatNumber(pe.import_count)} / ${formatNumber(pe.exports_count)}`],
            ["Signature", pe.general?.has_signature ? "present (not verified)" : "none"],
            ["Debug info / TLS", `${pe.general?.has_debug ? "yes" : "no"} / ${pe.general?.has_tls ? "yes" : "no"}`],
          ]}
        />
        <div className="chiprow">
          <span className="chiprow-label">Exploit mitigations</span>
          {MITIGATIONS.map(([flag, name]) => (
            <Chip key={flag} tone={dll.includes(flag) ? "good" : "warn"}>
              {dll.includes(flag) ? "✓" : "✗"} {name}
            </Chip>
          ))}
        </div>
        {pe.characteristics && pe.characteristics.length > 0 && (
          <div className="chiprow">
            <span className="chiprow-label">Characteristics</span>
            {pe.characteristics.map((c) => (
              <Chip key={c}>{humanize(c).toLowerCase()}</Chip>
            ))}
          </div>
        )}
      </Card>
      <Card title="Sections" aside={<span className="muted">{pe.sections.length}</span>}>
        {pe.sections.length ? (
          <div className="tablewrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th className="num">Raw size</th>
                  <th className="num">Virtual size</th>
                  <th>Entropy</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {pe.sections.map((s, i) => {
                  const wx = s.props?.includes("MEM_EXECUTE") && s.props?.includes("MEM_WRITE");
                  return (
                    <tr key={`${i}-${s.name}`}>
                      <td className="mono">{s.name || "(unnamed)"}</td>
                      <td className="num">{formatBytes(s.size)}</td>
                      <td className="num">{formatBytes(s.vsize)}</td>
                      <td><EntropyBar value={s.entropy} /></td>
                      <td>
                        {wx && <Chip tone="bad">write + execute</Chip>}{" "}
                        <span className="muted small">{(s.props ?? []).map((p) => p.replace(/^(MEM_|CNT_)/, "").toLowerCase()).join(", ")}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty>No sections were parsed.</Empty>
        )}
      </Card>
    </div>
  );
}

const ELF_HARDENING: [string, string, boolean][] = [
  // [key, label, good-when-true]
  ["is_pie", "PIE (ASLR)", true],
  ["nx", "NX stack", true],
  ["relro", "RELRO", true],
  ["bind_now", "BIND_NOW", true],
  ["stripped", "stripped", false],
  ["is_static", "static", false],
];

function ElfStructure({ elf }: { elf: ElfInfo }) {
  const g = elf.general ?? {};
  const tc = elf.toolchain ?? {};
  const ops = elf.opcodes;
  const opTotal = ops?.class_counts ? Object.values(ops.class_counts).reduce((a, b) => a + b, 0) : 0;
  const toolchain = Object.entries(tc).filter(([, v]) => v).map(([k]) => humanize(k));
  return (
    <div className="stack">
      <Card title="ELF header">
        <Facts
          items={[
            ["Machine", elf.machine ?? "n/a"],
            ["Type", elf.file_type ?? "n/a"],
            ["Entry point", elf.entrypoint !== undefined ? `0x${elf.entrypoint.toString(16)}` : "n/a"],
            ["Entry section", elf.entry_section || "(none)"],
            ["Sections / segments", `${g.n_sections ?? 0} / ${g.n_segments ?? 0}`],
            ["Imports / exports", `${formatNumber(g.n_imports ?? 0)} / ${formatNumber(elf.exports_count ?? 0)}`],
            ["Overlay data", g.overlay ? "yes" : "no"],
            ["Compiler comment", elf.compiler_comment || "none"],
          ]}
        />
        <div className="chiprow">
          <span className="chiprow-label">Build</span>
          {ELF_HARDENING.map(([key, label, goodWhenTrue]) => {
            const on = Boolean(g[key]);
            const tone: Tone = goodWhenTrue ? (on ? "good" : "warn") : on ? "info" : "neutral";
            return (
              <Chip key={key} tone={tone}>
                {on ? "✓" : "✗"} {label}
              </Chip>
            );
          })}
        </div>
        <div className="chiprow">
          <span className="chiprow-label">Toolchain</span>
          {toolchain.length ? toolchain.map((t) => <Chip key={t}>{t}</Chip>) : <span className="muted small">nothing detected</span>}
        </div>
      </Card>
      {ops && ops.supported && ops.class_counts && opTotal > 0 && (
        <Card title="Instruction mix" aside={<span className="muted">{formatNumber(ops.instructions)} instructions ({ops.arch})</span>}>
          <div className="opmix">
            {Object.entries(ops.class_counts)
              .sort((a, b) => b[1] - a[1])
              .map(([k, n]) => (
                <div key={k} className="opmix-row">
                  <span className="opmix-name">{k}</span>
                  <div className="opmix-track">
                    <div className="opmix-fill" style={{ width: `${(n / opTotal) * 100}%` }} />
                  </div>
                  <span className="opmix-num">{((n / opTotal) * 100).toFixed(1)}%</span>
                </div>
              ))}
          </div>
        </Card>
      )}
      <Card title="Sections" aside={<span className="muted">{elf.sections?.length ?? 0}</span>}>
        {elf.sections?.length ? (
          <div className="tablewrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th className="num">Size</th>
                  <th>Entropy</th>
                </tr>
              </thead>
              <tbody>
                {elf.sections.map((s, i) => (
                  <tr key={`${i}-${s.name}`}>
                    <td className="mono">{s.name || "(null)"}</td>
                    <td className="muted small">{s.type}</td>
                    <td className="num">{formatBytes(s.size)}</td>
                    <td><EntropyBar value={s.entropy} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty>No section headers (common in packed or stripped-down binaries).</Empty>
        )}
        {elf.segments && elf.segments.length > 0 && (
          <div className="chiprow">
            <span className="chiprow-label">Segments</span>
            {elf.segments.map((s, i) => (
              <Chip key={`${i}-${s}`}>{s}</Chip>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

export function StructurePanel({ report }: { report: Report }) {
  if (report.pe) return report.pe.parsed ? <PeStructure pe={report.pe} /> : <Card><Empty>The PE structure could not be parsed.</Empty></Card>;
  if (report.elf) return report.elf.parsed ? <ElfStructure elf={report.elf} /> : <Card><Empty>The ELF structure could not be parsed.</Empty></Card>;
  return <Card><Empty>Not a PE or ELF file, so there is no structure to show.</Empty></Card>;
}

/* ------------------------------------------------------------- imports */
export function ImportsPanel({ report }: { report: Report }) {
  if (report.pe) {
    const groups = Object.entries(report.pe.suspicious_api_groups ?? {});
    return (
      <div className="stack">
        <Card title="Suspicious API groups">
          {groups.length ? (
            <div className="apigroups">
              {groups.map(([g, apis]) => (
                <div key={g} className="apigroup">
                  <div className="apigroup-name">{humanize(g)}</div>
                  <div className="chips">
                    {apis.map((a) => (
                      <Chip key={a} tone={g === "process_injection" || g === "keylogging" ? "bad" : "warn"}>
                        {a}
                      </Chip>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <Empty>None of the tracked suspicious APIs are imported.</Empty>
          )}
        </Card>
        <Card title="Imported libraries" aside={<span className="muted">{report.pe.libraries.length} DLLs · {formatNumber(report.pe.import_count)} functions</span>}>
          {report.pe.libraries.length ? <TextList items={report.pe.libraries} mono /> : <Empty>No imports.</Empty>}
        </Card>
      </div>
    );
  }
  if (report.elf) {
    return (
      <div className="stack">
        <Card title="Linked libraries" aside={<span className="muted">{report.elf.libraries?.length ?? 0}</span>}>
          {report.elf.libraries?.length ? <TextList items={report.elf.libraries} mono /> : <Empty>No shared libraries (statically linked or packed).</Empty>}
        </Card>
        <Card title="Imported symbols" aside={<span className="muted">sample of {report.elf.imports_sample?.length ?? 0}</span>}>
          {report.elf.imports_sample?.length ? <TextList items={report.elf.imports_sample} mono max={60} /> : <Empty>No imported symbols.</Empty>}
        </Card>
      </div>
    );
  }
  return <Card><Empty>Imports are only available for PE and ELF files.</Empty></Card>;
}

/* ------------------------------------------------------------- strings & IOCs */
export function IocsPanel({ report }: { report: Report }) {
  const groups = Object.entries(report.iocs ?? {});
  const elfCounts = Object.entries(report.elf?.linux_iocs ?? {}).filter(([, n]) => n > 0);
  const strs = report.elf?.strings;
  return (
    <div className="stack">
      <Card
        title="Indicators found in the file's bytes"
        aside={<span className="muted">network indicators are defanged and never clickable</span>}
      >
        {groups.length ? (
          <div className="iocgroups">
            {groups.map(([k, vals]) => (
              <div key={k} className="iocgroup">
                <div className="iocgroup-name">
                  {IOC_LABELS[k] ?? humanize(k)} <span className="muted">({vals.length}{vals.length >= 25 ? "+" : ""})</span>
                </div>
                <TextList items={NETWORK_IOCS.has(k) ? vals.map(defang) : vals} mono max={12} />
              </div>
            ))}
          </div>
        ) : (
          <Empty>No URLs, IPs, wallets, registry keys or similar indicators were found.</Empty>
        )}
      </Card>
      {report.elf && (
        <Card title="Linux string indicators">
          {elfCounts.length ? (
            <div className="chips">
              {elfCounts.map(([k, n]) => (
                <Chip key={k} tone="warn">
                  {humanize(k)}: {n}
                </Chip>
              ))}
            </div>
          ) : (
            <Empty>No Linux-specific suspicious strings.</Empty>
          )}
          {strs && (
            <Facts
              items={[
                ["Printable strings", formatNumber(strs.numstrings)],
                ["Average length", strs.avlength.toFixed(1)],
                ["String entropy", strs.entropy.toFixed(2)],
              ]}
            />
          )}
        </Card>
      )}
    </div>
  );
}

/* ------------------------------------------------------------- YARA */
const SEV_TONE: Record<Severity, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "info", none: "neutral" };
const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, none: 4 };

export function YaraPanel({ report, ruleCount }: { report: Report; ruleCount?: number }) {
  const hits = [...(report.yara ?? [])].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  return (
    <Card title="YARA matches" aside={ruleCount ? <span className="muted">checked against {formatNumber(ruleCount)} rules</span> : undefined}>
      {hits.length ? (
        <div className="tablewrap">
          <table className="table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Rule</th>
                <th>Description</th>
                <th>ATT&amp;CK</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {hits.map((h, i) => (
                <tr key={`${i}-${h.rule}`}>
                  <td><Chip tone={SEV_TONE[h.severity]}>{h.severity}</Chip></td>
                  <td className="mono">{h.rule}</td>
                  <td>{h.description || <span className="muted">no description</span>}</td>
                  <td className="mono small">{h.attack || "—"}</td>
                  <td className="muted small">{h.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty>No YARA rules matched.</Empty>
      )}
    </Card>
  );
}

/* ------------------------------------------------------------- raw JSON */
export function JsonPanel({ report }: { report: Report }) {
  const text = useMemo(() => JSON.stringify(report, null, 2), [report]);
  function download() {
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `secbox-${report.file.hash.sha256.slice(0, 16)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <Card title="Raw report" aside={<button type="button" className="btn" onClick={download}>Download JSON</button>}>
      <pre className="json">{text}</pre>
    </Card>
  );
}
