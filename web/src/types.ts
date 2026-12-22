// Shapes of the JSON returned by the SecBox API (secbox/web/app.py).
// Every string in a Report comes from the analysed sample and must be treated
// as hostile: render it as text only, never as HTML or as a link.

export type FileType = "pe" | "elf" | "unknown";
export type Severity = "critical" | "high" | "medium" | "low" | "none";

export interface Health {
  version: string;
  models: { pe: boolean; elf: boolean };
  yara: { sources: Record<string, number>; total: number };
  max_upload_mb: number;
  executes_files: boolean;
  stores_files: boolean;
}

export interface Caveat {
  level: "info" | "warn";
  text: string;
}

export interface Verdict {
  label: "malicious" | "benign" | "unknown";
  score: number;
  components: { static_ml: number | null; dynamic_ml: number | null; rule_floor: number };
  reasons: string[];
  models_available: boolean;
  note?: string;
}

export interface YaraHit {
  rule: string;
  source: string;
  severity: Severity;
  description: string;
  attack: string;
  author: string;
}

export interface PeSection {
  name: string;
  size: number;
  vsize: number;
  entropy: number;
  props: string[];
}

export interface PeInfo {
  parsed: boolean;
  machine: string | null;
  timestamp: number | null;
  characteristics: string[] | null;
  subsystem: string | null;
  dll_characteristics: string[] | null;
  general: Record<string, number>;
  entry_section: string;
  sections: PeSection[];
  libraries: string[];
  import_count: number;
  suspicious_api_groups: Record<string, string[]>;
  exports_count: number;
  high_entropy_sections: string[];
}

export interface ElfSection {
  name: string;
  size: number;
  entropy: number;
  flags: number;
  type: string;
}

export interface ElfInfo {
  parsed: boolean;
  strings?: { numstrings: number; avlength: number; printables: number; entropy: number };
  linux_iocs?: Record<string, number>;
  machine?: string;
  file_type?: string;
  entrypoint?: number;
  entry_section?: string;
  general?: Record<string, number>;
  toolchain?: Record<string, number>;
  compiler_comment?: string;
  libraries?: string[];
  imports_sample?: string[];
  exports_count?: number;
  sections?: ElfSection[];
  segments?: string[];
  wx_segments?: number;
  opcodes?: {
    arch: string;
    instructions: number;
    disassembled_bytes: number;
    supported: boolean;
    class_counts?: Record<string, number>;
    sysinfo_mnemonics?: Record<string, number>;
  };
}

export interface Report {
  file: {
    name: string;
    size: number;
    type: FileType;
    entropy: number;
    hash: { md5: string; sha1: string; sha256: string; tlsh: string | null };
  };
  iocs: Record<string, string[]>;
  pe?: PeInfo;
  elf?: ElfInfo;
  yara?: YaraHit[];
  features?: { kind: string; dim: number };
  timing_ms: { static: number };
  verdict: Verdict;
  entropy_profile: { chunk_size: number; values: number[] };
  caveats: Caveat[];
}
