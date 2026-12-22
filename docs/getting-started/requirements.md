# Requirements

What you need depends on which parts of SecBox you want to use. Static analysis
runs anywhere. The sandbox needs a virtual machine.

| | Static analysis (CLI + web UI) | Sandbox (detonation) |
|---|---|---|
| **macOS** | ✅ macOS 13 or newer | ✅ macOS 13 or newer, Apple Silicon or Intel |
| **Windows** | ✅ Windows 10/11, any edition | ⚠️ Windows 10/11 **Pro, Enterprise or Education** (needs Hyper-V). Untested |
| **Linux** | ✅ Any recent distribution | Not covered by the guides yet |

## Software

| Tool | Version | Needed for | Get it |
|---|---|---|---|
| **Git** | any recent | getting the code | [git-scm.com](https://git-scm.com/downloads) · `brew install git` · `winget install Git.Git` |
| **Python** | **3.12** | everything | [python.org](https://www.python.org/downloads/) · `brew install python@3.12` · `winget install Python.Python.3.12` |
| **Node.js** | **22 or newer** | building the web UI (once) | [nodejs.org](https://nodejs.org/) · `brew install node` · `winget install OpenJS.NodeJS.LTS` |
| **Podman** | **5.0 or newer** | the sandbox only | [podman.io](https://podman.io/docs/installation) · `brew install podman` · `winget install RedHat.Podman` |
| **uv** | optional | faster Python installs | [docs.astral.sh/uv](https://docs.astral.sh/uv/) · `brew install uv` |

Check what you have:

```bash
git --version
python3.12 --version      # Windows: py -3.12 --version
node --version
podman --version          # sandbox only
```

## Hardware

| | Static analysis | Sandbox |
|---|---|---|
| CPU | any | 4 cores recommended (2 minimum) |
| Memory | 2 GB free | 4 GB for the VM, on top of your normal use |
| Disk | ~3 GB (Python libraries, YARA rules, models) | another 40 GB for the VM |

## A note on where you run it

Static analysis never executes files, so it's safe on an everyday computer. Your
antivirus may still quarantine malware samples as soon as they're saved to disk.

For **live malware in the sandbox**, use a computer you could wipe without losing
anything important. The sandbox is built so samples can't reach your computer (see
the [safety model](../sandbox/overview.md)), but a dedicated analysis machine is
always the safest choice.
