# Install SecBox

Run everything from the `SecBox` folder you [cloned](get-the-code.md). Commands are
shown for **macOS / Linux** first, then **Windows (PowerShell)**.

## 1. Create a Python environment

A virtual environment keeps SecBox's libraries separate from the rest of your system.

**macOS / Linux**

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

**Windows**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt
```

> **Using uv?** `uv venv .venv --python 3.12` then
> `uv pip install --python .venv/bin/python -r requirements.txt` does the same,
> faster.

This installs the parsers (LIEF, Capstone), YARA, the ML libraries (scikit-learn,
LightGBM, PyTorch) and the web server. Expect a few minutes and about 2 GB.

> In the rest of the docs, `python` means the environment's Python:
> `.venv/bin/python` on macOS/Linux, `.venv\Scripts\python` on Windows. You can
> also activate it once per terminal (`source .venv/bin/activate` or
> `.venv\Scripts\Activate.ps1`) and then just type `python`.

## 2. Download the trained models

```bash
python scripts/download_models.py
```

This fetches about 23 MB of models from the project's GitHub Release and checks
each file against a checksum stored in the repository. See [Models](models.md) for
what each one is.

## 3. Download the YARA rule pack

```bash
python scripts/download_yara_rules.py
```

This downloads the [YARA-Forge](https://github.com/YARAHQ/yara-forge) "core" pack
(about 5,000 public rules) and compiles it into `rules/yara-forge-core.compiled`.
SecBox's own 10 rules in `rules/secbox.yar` are always used as well. Re-run it
now and then to get new rules.

## 4. Build the web interface

Only needed if you want the [web UI](../static-analysis/web-ui.md). The CLI works
without it.

```bash
cd web
npm install
npm run build
cd ..
```

This writes the finished interface into `secbox/web/static/`. Node.js isn't needed
again unless you update or change the UI.

## 5. Check the install

```bash
python -m pytest -q                       # the test suite; no VM needed
python scripts/download_models.py --check # all models present and verified
```

You should see all tests pass and `All models verified.`

## What you have now

| | Command |
|---|---|
| Scan a file from the terminal | `python -m secbox.cli scan <file>` |
| Start the web UI | `python -m secbox.web` → http://localhost:8765 |
| Set up the sandbox (optional) | [Sandbox overview](../sandbox/overview.md) |

**Next:** [Your first scan](first-scan.md).
