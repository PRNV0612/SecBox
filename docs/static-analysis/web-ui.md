# Static analysis UI

A web page on your own computer for looking inside Windows PE and Linux ELF files
**without running them**: drop a file in, get a verdict, its hashes, structure,
imports, strings, YARA matches and an entropy chart. It doesn't need the sandbox,
and works on macOS, Linux and Windows.

The [live demo](https://prnv0612.github.io/SecBox/demo) is this same interface,
showing reports made ahead of time.

## Start it

With SecBox [installed](../getting-started/install.md), including the UI build step:

```bash
python -m secbox.web
```

Then open **http://localhost:8765** in your browser. Stop it with `Ctrl+C`.

Options:

| Option / variable | Default | Meaning |
|---|---|---|
| `--port 9000` | `8765` | Port to listen on |
| `--host` | `127.0.0.1` | Only loopback addresses are accepted |
| `SECBOX_MAX_UPLOAD_MB` | `64` | Largest file accepted |
| `SECBOX_MAX_CONCURRENT` | `2` | Analyses that may run at the same time |

## Use it

1. **Drop a file** on the page, or click the box to choose one.
2. Read the **verdict card** first:
   - **Malicious / Likely benign / No verdict**, with a score from 0 to 1. The
     marker on the bar shows where the score falls against the 0.5 threshold.
   - **Static ML model**: the classifier's score. **Rule floor**: the minimum score
     forced by a high-severity YARA rule, if any.
   - **Why**: the rules that pushed the score up.
   - **Warnings** (yellow) tell you when to trust the score less. For example: the
     ELF model only knows x86-64, the score is close to 0.5, or no model is installed.
3. Then look through the tabs:

| Tab | What it shows | What to look for |
|---|---|---|
| **Overview** | Plain-English key findings, ranked; entropy across the file | Red/yellow findings first. In the chart, long flat runs above the dashed 7.2 line are packed or encrypted data |
| **Structure** | PE/ELF header facts, exploit mitigations, sections with entropy bars; for ELF, the instruction mix | Sections that are *write + execute*, very high entropy, missing ASLR/DEP, odd compile timestamps |
| **Imports** | Imported libraries and functions; PE functions grouped by what they enable | Process injection and keylogging groups are the strongest warnings |
| **Strings & IOCs** | URLs, IPs, onion addresses, wallets, registry keys, mining pools found in the bytes | Hard-coded IPs, mining pools, wallet addresses |
| **YARA** | Every rule that matched, by severity, with ATT&CK IDs | Any `high` or `critical` match |
| **Raw JSON** | The full report, with a **Download JSON** button | Save it to share or compare |

Click **Copy** next to a hash to copy it, for example to search for it on a threat
intelligence site.

## Why it's safe to use

- **Files are never executed.** The server only reads the bytes.
- **Files never touch the disk.** They're analysed in memory and dropped when the
  response is sent. Nothing is kept between uploads (no history).
- **Local only.** The server listens on `127.0.0.1` and refuses to start on any
  other address. It also rejects requests whose `Host` header isn't `localhost`,
  `127.0.0.1` or `[::1]`, which blocks *DNS rebinding* (a trick that lets a website
  open in your browser talk to servers on your computer).
- **Text from the sample is treated as hostile.** Malware can carry strings like
  `<script>…`. The UI shows all sample-derived text as plain text, never as HTML,
  and a strict Content-Security-Policy blocks any script that isn't SecBox's own.
- **Network indicators are defanged** (`hxxps[://]evil[.]com`) and never clickable.
- Upload size is capped (64 MB by default) and at most 2 analyses run at once.

Static analysis can't see what a file does when it runs (droppers, payloads that
only unpack at runtime). Every report says so. For behaviour, use the
[sandbox](../sandbox/overview.md).

## Without models or rules

In a fresh clone without [models](../getting-started/models.md), the header shows
**PE model** and **ELF model** in yellow and reports have no ML score. Without the
YARA-Forge pack, only SecBox's own 10 rules run. Everything else still works.

## Change the interface

Run the API and the Vite dev server side by side, which gives instant reload on
frontend edits:

```bash
python -m secbox.web               # terminal 1: API on :8765
cd web && npm run dev                         # terminal 2: UI on :5173, proxies /api to :8765
```

Open **http://localhost:5173**. When you're done, run `npm run build` so
`python -m secbox.web` serves the new version.

| Path | Contents |
|---|---|
| `secbox/web/app.py` | FastAPI app: endpoints, Host check, security headers, caveats, entropy profile |
| `secbox/web/__main__.py` | `python -m secbox.web` launcher (refuses non-loopback hosts) |
| `web/src/App.tsx` | Page layout, upload flow, tabs |
| `web/src/components/` | Verdict card, file card, entropy chart, drop zone, tab panels |
| `web/src/findings.ts` | Turns a report into ranked plain-English findings |
| `web/src/format.ts` | Formatting and defanging helpers |
| `web/src/types.ts` | TypeScript types for the report JSON |
| `tests/test_web.py` | API tests: safety rules, limits, caveats |

Checks:

```bash
python -m pytest tests/test_web.py -q
cd web && npm run typecheck
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| Page says *"The SecBox UI has not been built yet"* | Run `cd web && npm install && npm run build`, then restart the server |
| *"Can't reach the SecBox server"* banner | The Python server isn't running, or you opened a different port |
| `address already in use` | Another program uses 8765: `python -m secbox.web --port 9000` |
| *"File is larger than the 64 MB limit"* | Set `SECBOX_MAX_UPLOAD_MB=128` before starting the server |
| *"SecBox only answers on localhost"* | You opened it through another hostname or IP; use `http://localhost:8765` |
| PE/ELF model chips are yellow | Models aren't installed (see [Without models or rules](#without-models-or-rules)) |
| ELF score with an "x86-64 only" warning | Expected for ARM/MIPS binaries: the ELF model was trained on x86-64 |
| Windows: `npm` not found | Install Node.js 22+ (`winget install OpenJS.NodeJS.LTS`) and reopen the terminal |
