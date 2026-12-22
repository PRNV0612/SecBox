# Your first scan

With SecBox [installed](install.md), you can scan a file three ways. All of them
**read** the file and never run it.

You need a file to try. Any program on your computer works, for example:

| | Example file |
|---|---|
| macOS / Linux | a Linux binary if you have one, or any Windows `.exe` you downloaded |
| Windows | `C:\Windows\System32\notepad.exe` |
| Any system | the Python launcher that ships with pip: `.venv/lib/python3.12/site-packages/pip/_vendor/distlib/t64.exe` (Windows venvs: `.venv\Lib\site-packages\pip\_vendor\distlib\t64.exe`) |

## 1. The web interface

```bash
python -m secbox.web
```

Open **http://localhost:8765**, drop the file on the page, and read the verdict.
[Static analysis UI](../static-analysis/web-ui.md) explains every part of the page.
Stop the server with `Ctrl+C`.

## 2. The command line

```bash
python -m secbox.cli scan path/to/file.exe
```

A one-line summary goes to the terminal and the full report is printed as JSON:

```
# t64.exe: BENIGN (score 0.0012) []
{
  "file": { "name": "t64.exe", "size": 108544, "type": "pe", … },
  "verdict": { "label": "benign", "score": 0.0012, "reasons": [], … },
  …
}
```

Save the report with `--out report.json`. See [Command line](../static-analysis/cli.md).

## 3. From Python

```python
from secbox.verdict import analyze_file

report = analyze_file("path/to/file.exe")
print(report["verdict"]["label"], report["verdict"]["score"])
for hit in report.get("yara", []):
    print(hit["severity"], hit["rule"])
```

## Reading the result

The verdict has three parts:

- **label**: `malicious`, `benign`, or `unknown` (no model applies and no rule fired).
- **score**: 0 to 1. At 0.5 or above the label is malicious.
- **reasons**: the YARA rules or sandbox behaviours that pushed the score up.

[Reading a report](../static-analysis/reports.md) explains the rest of the report.

## What next

- **Look at more files** in the [web UI](../static-analysis/web-ui.md).
- **Watch a Linux program run** with the [sandbox](../sandbox/overview.md).
- **Understand the score** in [How it works](../concepts/how-it-works.md).
