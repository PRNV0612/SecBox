# Reading a report

Every analysis produces one JSON report. The web UI shows it as cards and tabs;
the CLI and API give you the JSON itself. This page explains each part.

## `verdict`

```json
"verdict": {
  "label": "malicious",
  "score": 0.85,
  "components": { "static_ml": 0.12, "dynamic_ml": null, "rule_floor": 0.85 },
  "reasons": ["YARA:SECBOX_Cryptominer(high)"],
  "models_available": true
}
```

| Field | Meaning |
|---|---|
| `label` | `malicious` (score ≥ 0.5), `benign`, or `unknown` when no model applies and no rule fired |
| `score` | 0 to 1: the highest of the ML scores, raised to the rule floor if a rule fired |
| `components.static_ml` | The file-type model's score; `null` if no model applies |
| `components.dynamic_ml` | The behaviour model's score, only after [detonation](../sandbox/usage.md) |
| `components.rule_floor` | The minimum score forced by a YARA rule or sandbox behaviour |
| `reasons` | Each rule or behaviour that pushed the score up, with its severity |

**The rule floor.** A matching rule is direct evidence, so it sets a minimum score
the ML model can't argue down: **critical → 0.95, high → 0.85, medium → 0.6**. In the
example, the model thought the file was clean (0.12), but a high-severity YARA rule
made the verdict malicious (0.85).

## `file`

Name, size, `type` (`pe`, `elf` or `unknown`), whole-file Shannon `entropy` (0 to 8),
and `hash`: MD5, SHA-1, SHA-256 and **TLSH**. TLSH is a *fuzzy* hash: files that are
nearly the same get nearly the same TLSH, so you can find variants of a known sample.

## `pe` (Windows files)

| Field | What to look for |
|---|---|
| `machine`, `subsystem`, `timestamp` | Compile timestamps in the future or before 2000 are usually forged |
| `dll_characteristics` | Missing `DYNAMIC_BASE` (ASLR), `NX_COMPAT` (DEP) or `GUARD_CF` (CFG) means older or deliberately weakened code |
| `sections` | Name, size, entropy and permissions. Sections that are **writable and executable**, or have entropy above ~7.2, suggest packing or self-modifying code |
| `libraries`, `import_count` | Very few imports plus high entropy is a classic packer sign |
| `suspicious_api_groups` | Imports grouped by capability: `process_injection`, `keylogging`, `anti_debug`, `dynamic_resolution`, `persistence`, `network`, `crypto` |
| `high_entropy_sections` | Sections that look compressed or encrypted |

## `elf` (Linux files)

| Field | What to look for |
|---|---|
| `machine`, `file_type`, `entrypoint` | The CPU it's built for and where execution starts |
| `general` | Hardening and shape: `is_pie`, `nx`, `relro`, `bind_now`, `is_static`, `stripped`, `overlay`. IoT malware is typically **static, stripped, no PIE** |
| `toolchain` | Go, Rust, C++, **UPX-packed**, debug info, build ID, packed-looking entropy |
| `sections`, `segments`, `wx_segments` | Memory regions that are **writable and executable** are a strong warning |
| `libraries`, `imports_sample` | Shared libraries and some imported symbols |
| `linux_iocs` | Linux-specific strings: cron/systemd/`authorized_keys` persistence, `/tmp` and `/dev/shm` use, `wget`/`curl`/`busybox` downloaders, `chmod +x`, mining, container/VM probes, `LD_PRELOAD` |
| `opcodes` | The **instruction mix**: counts per instruction category (arithmetic, memory, control flow, crypto-like, system calls…). The categories are the same on every CPU type, so ARM and x86 binaries can be compared |

## `iocs`: indicators of compromise

Strings in the file that look like things an investigator would search for: URLs,
IPv4 addresses, onion addresses, Bitcoin and Monero wallets, mining pools
(`stratum+tcp://`), Windows registry keys and paths, and long base64 blobs. The web UI **defangs**
network indicators (`hxxps[://]example[.]com`) so they can't be clicked by accident.

These are just strings found in the bytes. An IP in a file isn't proof the program
connects to it.

## `yara`

Each matched rule: `rule`, `source` (`secbox` or `yara-forge`), `severity`,
`description` and a MITRE ATT&CK technique ID (`attack`) where the rule gives one.

## `caveats` (web UI and API)

Warnings about how far to trust this report, for example:

- the ELF model was trained on x86-64 and this file is ARM;
- the score is close to 0.5 and no rule fired;
- the PE file couldn't be fully parsed (often deliberate, to break analysis tools);
- static analysis can't see runtime behaviour.

## `entropy_profile` (web UI and API)

Entropy of each chunk of the file, from start to end, for the chart. Flat runs near
8 are compressed or encrypted data; a packed program usually shows one long high run.

## `dynamic` (after detonation)

Behaviours seen in the sandbox, each with severity, ATT&CK ID and evidence. See
[Detonate a file](../sandbox/usage.md#reading-the-result).
