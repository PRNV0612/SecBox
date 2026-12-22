# SecBox — Efficient & Lightweight Malware Analysis

An efficient, lightweight malware-analysis framework with defenses for recent
(2024–2025) attack vectors.

**[Website & documentation](https://prnv0612.github.io/SecBox/)** ·
**[Live demo](https://prnv0612.github.io/SecBox/demo)** ·
**[Get started](https://prnv0612.github.io/SecBox/docs/getting-started/get-the-code)**

SecBox is a containerized hybrid malware-analysis framework:

- **Static analysis** of Windows PE and Linux ELF files (EMBER-compatible PE
  features, a custom ELF feature set with architecture-neutral opcodes, YARA).
- **Dynamic analysis** of Linux ELF behaviour inside a **gVisor** sandbox, with
  syscall telemetry captured by the sandbox kernel (invisible to the sample).
- **Machine-learning classification** (LightGBM / RandomForest, plus a BiLSTM on
  syscall sequences) with a transparent fusion layer.
- **Hardening against modern evasion**: container-fingerprint disguise, a
  differential re-run detector, io_uring/eBPF syscall-bypass blocking, and an
  adversarial-robustness study of the static model.

> Scope: containers cannot execute Windows malware, so **dynamic
> analysis targets Linux ELF**; the Windows dynamic path is a documented
> plug-in point for a Sysmon-instrumented Windows VM. PE support is static + ML.

## Architecture

```
          sample (PE / ELF)
                 │
     ┌───────────┴───────────┐
 STATIC (any OS)        DYNAMIC (ELF only)
 EMBER/ELF features     gVisor container (runsc):
 + YARA (5k+ rules)       no host mounts, --network=none
 + TLSH fuzzy hash        read-only, cap-drop=ALL, non-root
       │                   io_uring/eBPF off, rlimits
       │                 gVisor strace telemetry
       │                       │
 PE / ELF ML model      dynamic ML model + behaviour grammar
       └───────────┬───────────┘
              fusion → verdict + score + reasons (JSON / ELK)
```

## Safety model (how the host kernel is protected)

The detonation sandbox runs in a **dedicated Podman VM (`secbox-vm`) with no host
folders mounted**, so a container escape cannot reach macOS files. Inside it:

| Layer | Control |
|---|---|
| Kernel boundary | **gVisor** user-space kernel — the sample never calls the real kernel |
| VM kernel | `io_uring` disabled, unprivileged eBPF off, `ptrace_scope=2`, `dmesg_restrict` |
| Container | read-only rootfs, `--cap-drop=ALL`, `no-new-privileges`, unprivileged user (`deploy`) |
| Network | `--network=none`, or an **internal** sinkhole net with no route out |
| Resources | memory cap, `pids-limit`, `nproc` rlimit, hard timeout |
| Samples | streamed into the VM disk and bind-mounted **from inside the VM**, never from the host |

`sandbox/escape_audit.sh` launches a probe container under the exact profile and
fails if any of its escape attempts succeeds; it also checks the VM itself for
shared host folders and host-program interop. `vm_setup.sh` refuses to run if the
VM has any host mount.

## Layout

```
secbox/static/     PE (EMBER v2) + ELF feature extractors, opcodes, YARA, analyzer
secbox/dynamic/    gVisor runner, strace parser, behaviour grammar, scenarios
secbox/ml/         metrics, training-time helpers, prediction
secbox/verdict.py  fusion of static + dynamic + rules into a verdict
secbox/web/        local web API (FastAPI) serving the static-analysis UI
web/               UI source (React + TypeScript + Vite)
docs/              documentation (rendered by the website)
site/              the website (Docusaurus)
sandbox/           VM provisioning, runner image, sinkhole, escape audit
rules/             SecBox YARA rules + YARA-Forge core pack
scripts/           dataset building, model training, adversarial study, benchmarks
tests/             unit tests (no VM required)
models/            metrics JSON; trained models are downloaded here
```

## Quick start

Full instructions for macOS and Windows: **[Get started](https://prnv0612.github.io/SecBox/docs/getting-started/get-the-code)**
(the same pages are in [`docs/`](docs/intro.md)).

```bash
git clone https://github.com/PRNV0612/SecBox.git
cd SecBox
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/download_models.py        # trained models, checksum-verified
.venv/bin/python scripts/download_yara_rules.py    # YARA-Forge core rules
(cd web && npm install && npm run build)           # web UI (needs Node.js 22+)
.venv/bin/python -m secbox.web                     # open http://localhost:8765
```

Scan from the terminal:

```bash
python -m secbox.cli scan sample.exe                 # static analysis + ML verdict
python -m secbox.cli scan sample.elf --detonate      # + run it in the sandbox
```

The sandbox needs a dedicated Podman VM:
[macOS](docs/sandbox/setup-macos.md) · [Windows](docs/sandbox/setup-windows.md).

## Datasets

- **PE**: EMBOD (EMBER + BODMAS), ~934K pre-extracted 2381-dim vectors (Kaggle).
- **ELF benign**: compiled binaries from `nimrodpar/Labeled-Elfs` + binaries from
  stock container images (debian, alpine, nginx, redis, …).
- **ELF malware**: `Labeled-Elfs` (Mirai/BASHLITE/…), features extracted
  statically; the binaries are never executed and are deleted after extraction.
- **Dynamic**: sandbox runs of benign tools used normally vs. driven into malicious
  behaviour patterns (ransomware, C2, persistence, miner, evasion, recon). The
  dynamic model detects *behaviour patterns*, not real malware binaries.

Measured results: [docs/results.md](docs/results.md).

## Tests

```bash
.venv/bin/python -m pytest -q      # unit + web API tests, no VM needed
(cd web && npm run typecheck)      # frontend type check
sandbox/escape_audit.sh            # sandbox containment (needs secbox-vm)
```

## Documentation

| | |
|---|---|
| [Get the code](docs/getting-started/get-the-code.md) · [Install](docs/getting-started/install.md) · [Models](docs/getting-started/models.md) | Clone from GitHub, install, download models |
| [Static analysis UI](docs/static-analysis/web-ui.md) · [CLI](docs/static-analysis/cli.md) · [Reports](docs/static-analysis/reports.md) · [API](docs/static-analysis/api.md) | Scanning files without running them |
| [Sandbox](docs/sandbox/overview.md) | Setting up and using the detonation sandbox |
| [How it works](docs/concepts/how-it-works.md) · [Design choices](docs/concepts/design-choices.md) | The ideas, in plain English, and why each tool was chosen |
| [Results](docs/results.md) | Measured accuracy, robustness and performance |
| [Contributing](docs/contributing.md) | Forks, branches, pull requests |
