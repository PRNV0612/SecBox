# SecBox — Efficient & Lightweight Malware Analysis

An efficient, lightweight malware-analysis framework with defenses for recent
(2024–2025) attack vectors.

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
docs/              setup and usage guides
sandbox/           VM provisioning, runner image, sinkhole, escape audit
rules/             SecBox YARA rules + YARA-Forge core pack
scripts/           dataset building, model training, adversarial study, benchmarks
tests/             unit tests (no VM required)
models/            trained models + metrics JSON
```

## Setup

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt   # or the libs below
```
Libraries: `lief capstone yara-python py-tlsh numpy scikit-learn lightgbm torch pandas pyarrow joblib kagglehub`,
plus `fastapi uvicorn python-multipart` for the web UI.

Sandbox (macOS + Podman; Windows via Hyper-V, untested). **Full guide:
[docs/SANDBOX.md](docs/SANDBOX.md).**
```bash
sandbox/create_vm.sh            # dedicated VM, no host mounts
podman machine start secbox-vm
sandbox/vm_setup.sh             # gVisor + hardening + escape audit
python -c "from secbox.dynamic.runner import Sandbox; Sandbox().build_image('sandbox/runner')"
sandbox/sinkhole/start_sinkhole.sh
```

## Usage

### Web UI (static analysis)

A local page for dropping in a PE or ELF file and reading the verdict, structure,
imports, strings, YARA matches and entropy. Files are analysed in memory and never
executed or stored. **Guide: [docs/WEB_UI.md](docs/WEB_UI.md).**

```bash
cd web && npm install && npm run build && cd ..   # once (needs Node.js 22+)
python -m secbox.web                               # then open http://localhost:8765
```

### Command line

```bash
# static analysis only
python -m secbox.cli static sample.exe

# full analysis + ML verdict
python -m secbox.cli scan sample.exe

# ELF with dynamic detonation in the sandbox
python -m secbox.cli scan sample.elf --detonate
```

## Datasets

- **PE**: EMBOD (EMBER + BODMAS), ~934K pre-extracted 2381-dim vectors (Kaggle).
- **ELF benign**: compiled binaries from `nimrodpar/Labeled-Elfs` + binaries from
  stock container images (debian, alpine, nginx, redis, …).
- **ELF malware**: `Labeled-Elfs` (Mirai/BASHLITE/…), features extracted
  statically; the binaries are never executed and are deleted after extraction.
- **Dynamic**: sandbox runs of benign tools used normally vs. driven into malicious
  behaviour patterns (ransomware, C2, persistence, miner, evasion, recon). The
  dynamic model detects *behaviour patterns*, not real malware binaries.

See `EVALUATION.md` for measured results.

## Tests

```bash
.venv/bin/python -m pytest -q      # unit + web API tests, no VM needed
(cd web && npm run typecheck)      # frontend type check
sandbox/escape_audit.sh            # sandbox containment (needs secbox-vm)
```

## Documentation

| | |
|---|---|
| [docs/WEB_UI.md](docs/WEB_UI.md) | Install, run and use the static-analysis web UI |
| [docs/SANDBOX.md](docs/SANDBOX.md) | Set up and use the detonation sandbox on macOS and Windows |
| [CONCEPTS.md](CONCEPTS.md) | The engineering ideas and design choices, in plain English |
| [EVALUATION.md](EVALUATION.md) | Measured results |
