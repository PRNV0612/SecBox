# Command line

The `secbox.cli` module scans files from a terminal. It's handy for scripts and for
many files at once.

```bash
python -m secbox.cli <command> <file> [options]
```

## `scan`: full analysis and verdict

```bash
python -m secbox.cli scan suspicious.exe
```

Runs static analysis, then the ML model and rules, and prints:

- a one-line summary on **stderr**: `# suspicious.exe: MALICIOUS (score 0.93) [...]`
- the full report as JSON on **stdout**

| Option | Default | Meaning |
|---|---|---|
| `--out report.json` | (stdout) | Write the JSON to a file instead |
| `--detonate` | off | Also run the file in the [sandbox](../sandbox/usage.md). Linux ELF only; needs the sandbox VM running |
| `--timeout 90` | `40` | Seconds a detonated sample may run |

## `static`: static analysis only, no verdict

```bash
python -m secbox.cli static suspicious.exe --no-yara
```

Prints the static report without the ML verdict. `--no-yara` skips the YARA scan.
Useful when you only want structure, imports and IOCs.

## Scan a folder

The CLI takes one file at a time. A shell loop handles a folder:

```bash
mkdir -p reports
for f in samples/*; do
  python -m secbox.cli scan "$f" --out "reports/$(basename "$f").json"
done
```

On Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force reports | Out-Null
Get-ChildItem samples -File | ForEach-Object {
  python -m secbox.cli scan $_.FullName --out "reports\$($_.Name).json"
}
```

Each scan loads the models and rules again, so for large batches the Python API is
faster.

## From Python

```python
from secbox.verdict import analyze_file

for path in ["a.exe", "b.elf"]:
    r = analyze_file(path)                 # add detonate=True for the sandbox
    v = r["verdict"]
    print(path, v["label"], v["score"], v["reasons"])
```

Models and rules are loaded once and cached, so this is the fastest way to scan
many files. Lower-level pieces:

| Function | Returns |
|---|---|
| `secbox.verdict.analyze_file(path, detonate=False, timeout_s=40)` | Full report with verdict |
| `secbox.static.analyzer.analyze_file(path)` | `(report, feature_vector)` without a verdict |
| `secbox.static.analyzer.analyze_bytes(data, name)` | Same, for bytes in memory |
| `secbox.verdict.assess(report, vector)` | The verdict for a report and its feature vector |

## The CLI report and the web report

Both come from the same analysis. The web API adds two fields for display:
`entropy_profile` (the chart data) and `caveats` (the warnings). See
[Reading a report](reports.md).
