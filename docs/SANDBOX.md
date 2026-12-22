# SecBox Sandbox — Setup and Usage Guide

This guide takes you from nothing to safely detonating a Linux binary and reading
what it did. It covers **macOS** (built and tested) and **Windows** (written from
the same design, **not yet tested** — see the note in that section).

If you only want to look at files *without running them*, you don't need any of
this: use the static analysis UI ([WEB_UI.md](WEB_UI.md)) or
`python -m secbox.cli scan <file>`.

---

## Contents

1. [What you are building](#1-what-you-are-building)
2. [Safety rules — read these first](#2-safety-rules--read-these-first)
3. [Requirements](#3-requirements)
4. [Setup on macOS](#4-setup-on-macos)
5. [Setup on Windows](#5-setup-on-windows-untested)
6. [Using the sandbox](#6-using-the-sandbox)
7. [Day-to-day operation](#7-day-to-day-operation)
8. [Troubleshooting](#8-troubleshooting)
9. [How the isolation works](#9-how-the-isolation-works)

---

## 1. What you are building

The sandbox runs a suspicious **Linux (ELF)** program inside four nested walls and
records every system call it makes:

```
 Your computer (macOS or Windows)          ← must never be reachable
  └── secbox-vm: a dedicated Linux VM      ← wall 1: separate kernel, NO shared folders
       └── gVisor (runsc)                  ← wall 2: a kernel written in software
            └── locked-down container      ← wall 3: read-only, no privileges, no network
                 └── the sample            ← its syscalls are logged by gVisor, invisibly
```

**What it can and can't run**

| | |
|---|---|
| ✅ Linux ELF binaries (x86-64 and ARM64, matching the VM's CPU) | Detonated, traced, scored |
| ❌ Windows `.exe` / `.dll` | Containers can't run Windows programs. Use static analysis for PE files. |
| ⚠️ ELF for a different CPU (e.g. MIPS router malware) | Won't execute; static analysis still works |

---

## 2. Safety rules — read these first

These rules are what keep a sample from reaching your real computer. The setup
scripts enforce most of them and **refuse to continue** if one is broken.

1. **Never mount a host folder into `secbox-vm`.** No `-v ~/something:/x`, no
   shared folders. Samples are streamed into the VM's own disk instead.
2. **Never use the WSL backend on Windows.** WSL always shares Windows folders and
   lets Linux programs start Windows programs (details in section 5).
3. **Never skip the escape audit.** If `escape_audit.sh` reports any `FAIL`, do not
   run samples until it passes.
4. **Don't remove `--runtime=runsc`** or the hardening flags from the runner. Without
   gVisor, a kernel bug in the VM becomes the only thing between the sample and
   the VM.
5. **Keep samples in the VM.** Don't copy what a sample produced back to your host
   unless you know exactly what it is.
6. **Use a computer you can afford to wipe** for live malware work. The walls are
   strong, but the safest host is one with nothing valuable on it.

---

## 3. Requirements

| | macOS | Windows |
|---|---|---|
| OS | macOS 13 Ventura or newer (Apple Silicon or Intel) | Windows 10/11 **Pro, Enterprise or Education** (needs Hyper-V) |
| CPU | Virtualization is built in | Virtualization enabled in BIOS/UEFI |
| Podman | 5.0 or newer | 5.0 or newer |
| Python | 3.12 | 3.12 |
| Shell for the setup scripts | Terminal (zsh/bash) | **Git Bash**, run as Administrator |
| Free resources | 4 CPU cores, 4 GB RAM, 40 GB disk for the VM | Same |
| Internet | Needed once, to download gVisor and the base image | Same |

> **Windows Home** has no Hyper-V, so it can't run the detonation sandbox safely.
> Static analysis and the web UI work fine on Home.

---

## 4. Setup on macOS

Run everything from the project folder:

```bash
cd secbox    # the folder you cloned SecBox into
```

### Step 1 — Install the tools

```bash
brew install podman
```

Install the Python side if you haven't already (see the README):

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt
```

### Step 2 — Create the dedicated VM

```bash
sandbox/create_vm.sh
```

This runs `podman machine init secbox-vm --cpus 4 --memory 4096 --disk-size 40 --rootful --volume ""`.
The `--volume ""` is the important part: by default Podman shares `/Users`,
`/private` and `/var/folders` with its VM, and the empty value removes all of them.

You can change the size with environment variables:

```bash
SECBOX_VM_CPUS=2 SECBOX_VM_MEM=3072 sandbox/create_vm.sh
```

### Step 3 — Start it

Podman on macOS runs **one VM at a time**. If your default VM is running, stop it first:

```bash
podman machine stop podman-machine-default
```

```bash
podman machine start secbox-vm
```

### Step 4 — Provision and harden the VM

```bash
sandbox/vm_setup.sh
```

This script, in order:

1. **Refuses to continue** if the VM can see any host folder, checked two ways:
   Podman's own config, and the VM's real mounts from inside.
2. Hardens the VM kernel: turns off `io_uring` and unprivileged eBPF (two ways
   modern malware hides from monitoring), restricts `ptrace`, hides kernel pointers.
3. Removes Rosetta's x86 translator hook if present.
4. Downloads **gVisor**, **verifies its SHA-512 checksum**, and installs it.
5. Registers gVisor as a container runtime.
6. Installs a firewall so the sandbox network can't send traffic anywhere except
   the sinkhole.
7. Creates the VM-side workspace `/var/lib/secbox` (on the VM disk, not your Mac).
8. Runs the escape audit (next step) and fails if anything leaks.

It's safe to run again at any time.

### Step 5 — Check the escape audit

`vm_setup.sh` already ran it, but you can run it on its own at any time:

```bash
sandbox/escape_audit.sh
```

It starts a container with the **exact** sandbox profile, tries to break out, and
checks the VM itself. Every line must say `PASS`:

```
[secbox] escape audit against profile (gVisor, no net, read-only, nobody)
  PASS no /Users host mount
  PASS rootfs is read-only
  PASS kernel is gVisor
  PASS no network egress
  PASS no DNS
  PASS runs as nobody
  PASS cannot gain privilege
  PASS io_uring unavailable
  PASS no podman socket
  PASS VM shares no host folders
  PASS VM cannot launch host programs
[secbox] audit: 11 passed, 0 failed
```

### Step 6 — Build the runner image

The runner image is the "fake ordinary server" that samples run in: a small
Linux system with common tools, a normal-looking user, and decoy documents that
ransomware-like behaviour can be observed on.

```bash
.venv/bin/python -c "from secbox.dynamic.runner import Sandbox; Sandbox().build_image('sandbox/runner')"
```

The build happens **inside the VM**. Your Mac only streams the build files in.

### Step 7 — (Optional) Start the network sinkhole

Without the sinkhole, samples have **no network at all**. With it, they get a fake
network where every DNS name resolves to the sinkhole, which records what the
sample tried to contact. There's still no route to the real internet.

```bash
sandbox/sinkhole/start_sinkhole.sh
```

It runs on an `--internal` Podman network (`10.188.0.0/16`, sinkhole at `10.188.0.2`)
that has no gateway, and the firewall from step 4 blocks it as a second layer.

### Step 8 — Smoke test

```bash
.venv/bin/python -c "
from secbox.dynamic.runner import Sandbox
r = Sandbox().run_command(['sh', '-c', 'echo hello from the sandbox; ls /home/deploy'])
print('exit', r.exit_code, '| behaviours:', [b['behaviour'] for b in r.behaviours])
print(r.stdout.splitlines()[0])   # stdout also carries gVisor's boot log after the program output
"
```

You should see `exit 0`, the `hello` line, and `behaviours: ['benign_activity']`.

You're done. Section 6 shows how to use it.

---

## 5. Setup on Windows (untested)

> ⚠️ **Not yet tested.** SecBox was built and verified on macOS. The Windows steps
> follow the same design, and the scripts include Windows-specific safety checks,
> but nobody has run them end to end on Windows yet. The scripts refuse to run if
> the VM can see host folders, so a wrong step should fail safely rather than
> expose your machine. Still, **run the escape audit and read every line**.

### Why Hyper-V and not WSL

Podman on Windows can run its VM in two ways: **WSL2** (the default) or **Hyper-V**.
SecBox requires **Hyper-V**. WSL2 breaks the safety rules in ways you can't turn
off completely:

- **WSL2 always shares Windows folders** with its Linux VMs over a protocol called
  9p (your `C:` drive at `/mnt/c`, plus Windows driver folders). A sample that
  escaped the container could read or encrypt your Windows files.
- **WSL interop** lets Linux programs launch Windows `.exe` files directly. An
  escaped sample could start `cmd.exe` or PowerShell on your real Windows.

`vm_setup.sh` and `escape_audit.sh` check for both from inside the VM and **refuse
to continue** if they find either.

### Step 1 — Enable Hyper-V

Open **PowerShell as Administrator**:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```

Restart when asked.

### Step 2 — Install the tools

In PowerShell:

```powershell
winget install -e --id RedHat.Podman
winget install -e --id Git.Git
winget install -e --id Python.Python.3.12
```

Then close and reopen your terminal so the new commands are on your `PATH`.

Set up Python in the project folder (PowerShell):

```powershell
cd C:\path\to\secbox
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

> **Line endings:** the repository's `.gitattributes` keeps the `.sh` scripts in
> Unix (LF) format. If you see `$'\r': command not found`, your copy was converted
> to Windows line endings: delete it and clone again with
> `git -c core.autocrlf=false clone <repo-url>`.

### Step 3 — Create and start the VM with Hyper-V

Hyper-V VMs must be created and started from an **Administrator** terminal. Open
**Git Bash → right-click → Run as administrator**, then:

```bash
cd /c/path/to/secbox
export CONTAINERS_MACHINE_PROVIDER=hyperv
sandbox/create_vm.sh
podman machine start secbox-vm
```

To make Hyper-V the permanent default instead of setting the variable each time,
create `%APPDATA%\containers\containers.conf` with:

```toml
[machine]
provider = "hyperv"
```

> Git Bash is used here because it passes the empty `--volume ""` argument
> correctly. Windows PowerShell 5.1 silently drops empty arguments, so it would
> create the VM **with** your home folder shared. (PowerShell 7.3+ passes it
> correctly.)

### Step 4 — Provision, audit, build, sinkhole

Still in the Administrator Git Bash, these are the same as on macOS:

```bash
sandbox/vm_setup.sh
sandbox/escape_audit.sh
.venv/Scripts/python -c "from secbox.dynamic.runner import Sandbox; Sandbox().build_image('sandbox/runner')"
sandbox/sinkhole/start_sinkhole.sh
```

Check that the audit shows **`11 passed, 0 failed`**, especially the last two lines
(`VM shares no host folders`, `VM cannot launch host programs`).

### Step 5 — Smoke test

```bash
.venv/Scripts/python -c "from secbox.dynamic.runner import Sandbox; r = Sandbox().run_command(['sh','-c','echo hello; ls /home/deploy']); print(r.exit_code, [b['behaviour'] for b in r.behaviours])"
```

> **Microsoft Defender** may quarantine malware samples as soon as they touch your
> disk. That's Defender working correctly. Serious malware work belongs on a
> dedicated, wipeable analysis machine rather than on a computer you also use for
> everything else.

---

## 6. Using the sandbox

Use `.venv/bin/python` on macOS and `.venv/Scripts/python` on Windows; the examples
below use `python` for short.

### 6.1 Detonate a file from the command line

```bash
python -m secbox.cli scan path/to/sample.elf --detonate
```

What happens:

1. Static analysis runs first (hashes, features, YARA, static ML score).
2. The file is **streamed into the VM's disk** over SSH. Nothing is shared.
3. It runs inside gVisor for up to `--timeout` seconds (default 40) with **no
   network**, as the unprivileged `deploy` user, among decoy documents.
4. gVisor's syscall log is turned into behaviours and a dynamic ML score.
5. Static and dynamic scores are fused into one verdict.

Useful options:

```bash
python -m secbox.cli scan sample.elf --detonate --timeout 90   # let slow samples act
python -m secbox.cli scan sample.elf --detonate --out report.json
```

The one-line summary is printed to stderr, the full JSON to stdout (or `--out`).

### 6.2 Reading the result

The report has the same static sections as the web UI, plus a `dynamic` section.
The key parts:

```json
"verdict": {
  "label": "malicious",
  "score": 0.97,
  "components": { "static_ml": 0.41, "dynamic_ml": 0.97, "rule_floor": 0.85 },
  "reasons": ["behaviour:mass_file_transformation(high)"]
},
"dynamic": {
  "behaviours": [
    { "behaviour": "mass_file_transformation", "severity": "high",
      "attack": "T1486", "evidence": "103 files rewritten, 101 removed …" }
  ]
}
```

- **`score`** is the higher of the static and dynamic ML scores, raised to a floor
  when a high-severity rule or behaviour fires.
- **`reasons`** explains every rule that pushed the score up.
- **`behaviours`** are the readable patterns found in the syscall trace, each with
  a MITRE ATT&CK technique ID and the evidence.

Behaviours SecBox recognises:

| Behaviour | Severity | ATT&CK | Meaning |
|---|---|---|---|
| `mass_file_transformation` | high | T1486 | Many files read, rewritten and removed: ransomware pattern |
| `mass_file_renaming` | high | T1486 | Many files renamed (e.g. to `.locked`) |
| `mass_file_deletion` | high | T1485 | Bulk deletion / wiping |
| `credential_file_access` | high | T1552 | Read `/etc/shadow`, SSH keys, cloud credentials… |
| `persistence_mechanism` | high | T1053/T1543/T1098 | Wrote cron, systemd, rc files or `authorized_keys` |
| `download_and_execute` | high | T1105 | Fetched something, made it executable, ran it |
| `fileless_execution` | high | T1620 | Ran code from memory (`memfd_create` + exec) |
| `periodic_network_beacon` | high | T1071 | Regular repeated contact: command-and-control beacon |
| `mining_pool_contact` | high | T1496 | Talked to a cryptomining pool |
| `environment_profiling` | medium | T1497 | Probed for VMs, containers or debuggers |
| `excessive_dns_lookups` | medium | T1568.002 | Many lookups: domain-generation algorithm pattern |
| `cpu_intensive_low_io` | medium | T1496 | Long CPU burn with little I/O: mining pattern |
| `io_uring_activity` | medium | T1562.001 | Used `io_uring`, a syscall-monitor bypass |
| `network_contact` | low | T1071 | Made a network connection |
| `heavy_process_spawning` | low | T1059 | Spawned many processes |
| `repeated_shell_execution` | low | T1059.004 | Ran a shell repeatedly |
| `ptrace_use` | low | T1622 | Used `ptrace` (anti-debugging or injection) |
| `benign_activity` | none | — | Nothing suspicious matched |

> The dynamic model was trained on benign tools driven into these behaviour
> patterns, not on live malware, so it detects **behaviour patterns**. Treat the
> behaviours list as the main evidence and the dynamic score as a summary of it.

### 6.3 Detonate with the sinkhole (fake network)

The CLI always runs with no network. To see what a sample *tries* to contact, use
the Python API with `network="sinkhole"` (start the sinkhole first, section 4 step 7):

```python
from secbox.dynamic.runner import Sandbox

sb = Sandbox()
res = sb.run_sample("path/to/sample.elf", timeout_s=60, network="sinkhole")
print(res.exit_code, res.timed_out, res.wall_s)
for b in res.behaviours:
    print(b["severity"], b["behaviour"], "-", b["evidence"])
```

Every DNS name the sample looks up resolves to the sinkhole, which logs the
lookup and accepts TCP connections so the sample shows its next step.

### 6.4 Catch sandbox-evading malware (differential re-run)

Some malware checks whether it's in a sandbox and stays quiet if so. gVisor can be
detected (its kernel reports `4.19.0-gvisor`). The differential mode runs the same
behaviour **twice**, once under gVisor and once under plain `crun` (which looks like
an ordinary Linux host), and compares what actually happened to the decoy files
and the network.

`Differential().run()` takes a **shell script**, which runs with `bash -c` inside
the runner image with the decoy documents at `/home/deploy/Documents`:

```python
from secbox.dynamic.differential import Differential

script = "cd ~/Documents && ls -la && uname -r"      # whatever behaviour you want to compare
result = Differential().run(script, network="none")
print(result["verdict"])          # "sandbox-evasion: ..." or "no differential behaviour"
print(result["outcome_gap"])      # how much more it did under crun (0 = same)
print(result["gvisor"], result["crun"])   # files created/deleted/modified, sinkhole contacts
```

> Today the differential mode runs scripts (this is how the evaluation's evasive
> scenario was tested). It doesn't yet take a sample file directly; to compare a
> real sample you would need to add it to the runner image first.

> The `crun` run has **one less wall**: no gVisor, so the sample talks to the VM's
> kernel directly. It is still inside the VM, which shares nothing with your
> computer. Only use differential mode after the escape audit passes.

### 6.5 Python API reference

| Call | What it does |
|---|---|
| `Sandbox(vm="secbox-vm", memory="512m", nproc=96, pids=256)` | Connects to the VM, fails if it isn't running |
| `Sandbox().run_sample(path, argv=None, timeout_s=40, network="none")` | Detonates a file. `network` is `"none"` or `"sinkhole"` |
| `Sandbox().run_command(cmd_list, timeout_s=40, network="none")` | Runs a command that is already in the runner image |
| `Sandbox().build_image("sandbox/runner")` | (Re)builds the runner image inside the VM |
| `Differential().run(script, network="none")` | gVisor-vs-crun evasion comparison |

Each run returns a `RunResult` with `exit_code`, `timed_out`, `wall_s`, `report`
(full dynamic report), `behaviours`, `vector` (ML features), `syscall_seq` and
`stdout`.

---

## 7. Day-to-day operation

| Task | Command |
|---|---|
| Start the sandbox | `podman machine stop podman-machine-default` then `podman machine start secbox-vm` |
| Stop it and go back to your normal Podman VM | `podman machine stop secbox-vm` then `podman machine start podman-machine-default` |
| Re-check containment (do this after any Podman or OS update) | `sandbox/escape_audit.sh` |
| See which VM is running | `podman machine list` |
| Rebuild the runner image (after editing `sandbox/runner/`) | the `build_image` command from step 6 |
| Restart the sinkhole | `sandbox/sinkhole/start_sinkhole.sh` (it replaces the old one) |
| Clear old run data inside the VM | `podman machine ssh secbox-vm -- "sudo rm -rf /var/lib/secbox/runs/*"` |
| Delete the sandbox completely | `podman machine rm secbox-vm` (removes the VM and everything any sample touched) |

**Updating gVisor:** change `GVISOR_RELEASE` near the top of `sandbox/vm_setup.sh`
to a newer release date from the
[gVisor releases page](https://gvisor.dev/docs/user_guide/install/), then run
`podman machine ssh secbox-vm -- "sudo rm /usr/local/bin/runsc"` and
`sandbox/vm_setup.sh` again. The checksum is verified on every install.

**After a suspicious run:** if anything looked wrong (a crash, a hang, an audit
failure), the cleanest fix is to delete and recreate the VM. It takes a few minutes
and guarantees nothing from the old one survives:

```bash
podman machine rm -f secbox-vm && sandbox/create_vm.sh && podman machine start secbox-vm && sandbox/vm_setup.sh
```

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `secbox-vm is not running` | The VM is stopped, or your default VM is running instead | `podman machine stop podman-machine-default && podman machine start secbox-vm` |
| `FATAL: VM 'secbox-vm' has host mounts` | The VM was created without `--volume ""` | `podman machine rm secbox-vm`, then `sandbox/create_vm.sh` |
| `FATAL: … can see host folders from inside` (Windows) | The VM is running under WSL | Recreate it with `CONTAINERS_MACHINE_PROVIDER=hyperv` (section 5) |
| `FATAL: … has WSL interop` | Same: WSL backend | Same fix |
| Escape audit shows a `FAIL` | Something in the isolation is broken | **Stop.** Don't run samples. Recreate the VM; if it still fails, check the Podman version |
| gVisor crashes at start with `directfs` errors | `--directfs=false` doesn't work on Apple Silicon | Don't add that flag; SecBox leaves it at gVisor's default |
| Sinkhole won't start: permission denied on `/sink` | SELinux blocking the mount | The script already passes `--security-opt label=disable`; make sure you're running the current script |
| Image build fails to download packages | A firewall rule is too strict | SecBox's firewall only blocks the sandbox subnet; check you haven't added a `policy drop` rule |
| Commands with `&&` or `|` misbehave over `podman machine ssh` | `podman machine ssh` joins arguments with spaces | Pass the remote script as **one** argument, as `runner.py` does |
| `$'\r': command not found` (Windows) | Scripts were converted to Windows line endings | Re-clone with `git -c core.autocrlf=false clone …` |
| Sample "does nothing" | It may need arguments, more time, or the network, or it's evading | Try `argv=[…]`, a longer `timeout_s`, `network="sinkhole"`, or the differential re-run |
| ARM vs x86 binary won't run | The VM's CPU architecture doesn't match the sample | Use a VM of the matching architecture; static analysis still works |

---

## 9. How the isolation works

| Layer | What it does | Set up by |
|---|---|---|
| **No shared folders** | The VM has no view of your files; samples are streamed in | `create_vm.sh` (`--volume ""`), checked by `vm_setup.sh` and the audit |
| **Separate kernel (VM)** | A kernel bug exploited by a sample hits the VM's kernel, not your computer's | Podman machine (Apple Hypervisor / Hyper-V) |
| **Hardened VM kernel** | `io_uring` and unprivileged eBPF off, `ptrace` restricted, kernel pointers hidden | `vm_setup.sh` |
| **gVisor** | The sample's syscalls go to a software kernel, not the VM's kernel; logged invisibly | `vm_setup.sh` + `--runtime=runsc` |
| **Container lockdown** | Read-only root, all capabilities dropped, `no-new-privileges`, non-root `deploy` user | `runner.py` + runner image |
| **No io_uring / eBPF** | Not offered by gVisor, and switched off in the VM kernel too | gVisor + `vm_setup.sh` |
| **Resource limits** | Memory cap, process limits, hard kill at the timeout | `runner.py` |
| **Network** | None by default; optional internal sinkhole with no gateway, plus a firewall | `start_sinkhole.sh`, `vm_setup.sh` |
| **Verification** | 11 escape probes against the exact profile and the VM | `escape_audit.sh` |

For the reasoning behind each choice (why gVisor over a full VM per sample, why
Podman, and so on), see [CONCEPTS.md](../CONCEPTS.md).
