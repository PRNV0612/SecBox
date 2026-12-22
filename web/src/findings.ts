import type { Report } from "./types";
import { ENTROPY_PACKED, IOC_LABELS, humanize, peTimestamp } from "./format";
import type { Tone } from "./components/ui";

export interface Finding {
  tone: Tone;
  text: string;
}

const PE_API_TEXT: Record<string, string> = {
  process_injection: "can write into and start code in other processes (process injection)",
  anti_debug: "checks for debuggers or timing (anti-analysis)",
  keylogging: "can watch keystrokes (keylogging)",
  crypto: "uses Windows encryption APIs",
  network: "can make network connections",
  persistence: "can change the registry or install services (persistence)",
  dynamic_resolution: "loads functions at runtime (can hide its real imports)",
};

const ELF_IOC_TEXT: Record<string, string> = {
  urls: "URLs",
  ipv4: "hard-coded IP addresses",
  procfs: "/proc references",
  persistence: "persistence locations (cron, systemd, rc.local…)",
  tmp_dirs: "temporary-directory paths",
  downloader: "downloader commands (wget/curl…)",
  chmod: "chmod commands",
  miner: "cryptominer strings",
  sandbox_probe: "sandbox/container detection strings",
  preload: "LD_PRELOAD references",
  shell: "shell command strings",
  base64_blob: "base64 blobs",
};

/** Turn the raw report into short, ranked, plain-English findings. */
export function keyFindings(r: Report): Finding[] {
  const out: Finding[] = [];

  const yara = r.yara ?? [];
  const serious = yara.filter((h) => h.severity === "critical" || h.severity === "high");
  if (serious.length)
    out.push({ tone: "bad", text: `${serious.length} high-severity YARA rule${serious.length > 1 ? "s" : ""} matched: ${serious.slice(0, 3).map((h) => h.rule).join(", ")}` });
  else if (yara.length)
    out.push({ tone: "warn", text: `${yara.length} lower-severity YARA rule${yara.length > 1 ? "s" : ""} matched` });

  if (r.pe) {
    const pe = r.pe;
    for (const [group, apis] of Object.entries(pe.suspicious_api_groups ?? {})) {
      const bad = group === "process_injection" || group === "keylogging";
      out.push({ tone: bad ? "bad" : "warn", text: `Imports suggest it ${PE_API_TEXT[group] ?? humanize(group)}: ${apis.join(", ")}` });
    }
    if (pe.high_entropy_sections?.length)
      out.push({ tone: "warn", text: `High-entropy sections (packed or encrypted data): ${pe.high_entropy_sections.join(", ")}` });
    const execWrite = pe.sections?.filter((s) => s.props?.includes("MEM_EXECUTE") && s.props?.includes("MEM_WRITE")) ?? [];
    if (execWrite.length)
      out.push({ tone: "bad", text: `Sections that are both writable and executable (common in self-unpacking code): ${execWrite.map((s) => s.name || "(unnamed)").join(", ")}` });
    const ts = peTimestamp(pe.timestamp);
    if (ts.odd) out.push({ tone: "warn", text: ts.odd });
    if (pe.parsed && pe.import_count === 0)
      out.push({ tone: "warn", text: "No imports at all, which is typical of packed files" });
    const dll = pe.dll_characteristics ?? [];
    const missing = [["DYNAMIC_BASE", "ASLR"], ["NX_COMPAT", "DEP"]].filter(([f]) => !dll.includes(f)).map(([, n]) => n);
    if (pe.parsed && missing.length) out.push({ tone: "info", text: `Built without ${missing.join(" and ")} protection` });
    if (pe.general?.has_signature) out.push({ tone: "info", text: "Has an Authenticode signature (not verified here)" });
  }

  if (r.elf && r.elf.parsed) {
    const e = r.elf;
    const iocs = Object.entries(e.linux_iocs ?? {}).filter(([k, n]) => n > 0 && k !== "urls");
    const loud = new Set(["miner", "sandbox_probe", "preload", "downloader", "persistence"]);
    for (const [k, n] of iocs)
      out.push({ tone: loud.has(k) ? "bad" : "warn", text: `${n} ${ELF_IOC_TEXT[k] ?? humanize(k)} in its strings` });
    if (e.wx_segments) out.push({ tone: "bad", text: `${e.wx_segments} segment(s) are writable and executable` });
    if (e.toolchain?.upx) out.push({ tone: "warn", text: "Packed with UPX" });
    else if (e.toolchain?.high_entropy_packed) out.push({ tone: "warn", text: "Looks packed (high-entropy code)" });
    if (e.general?.is_static) out.push({ tone: "info", text: "Statically linked (common for IoT malware, also for Go tools)" });
    if (e.general?.stripped) out.push({ tone: "info", text: "Symbols are stripped" });
    if (e.general && !e.general.nx) out.push({ tone: "warn", text: "Stack is executable (no NX)" });
  }

  const net = ["urls", "ipv4", "onion", "stratum"].filter((k) => r.iocs?.[k]?.length);
  if (net.length)
    out.push({ tone: "info", text: `Network indicators in its strings: ${net.map((k) => `${r.iocs[k].length} ${IOC_LABELS[k]}`).join(", ")}` });
  for (const k of ["btc_wallet", "xmr_wallet"]) if (r.iocs?.[k]?.length) out.push({ tone: "warn", text: `${IOC_LABELS[k]} found in its strings` });

  if (r.file.entropy >= ENTROPY_PACKED)
    out.push({ tone: "warn", text: `Overall entropy is ${r.file.entropy.toFixed(2)}/8, so most of the file is compressed or encrypted` });

  const rank: Record<Tone, number> = { bad: 0, warn: 1, info: 2, good: 3, neutral: 4 };
  return out.sort((a, b) => rank[a.tone] - rank[b.tone]);
}
