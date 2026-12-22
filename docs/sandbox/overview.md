# Sandbox overview

The sandbox **runs** a suspicious Linux program and records everything it does, so
you can see its behaviour rather than guess it from the file. It's optional: if you
only want to look at files *without running them*, use [static analysis](../static-analysis/web-ui.md).

## What you're building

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

Setting it up takes about 15 minutes, most of it downloading:

1. [Set up on macOS](setup-macos.md) (tested) or [on Windows](setup-windows.md) (untested).
2. [Detonate a file and read the result](usage.md).
3. [Day-to-day operation](operations.md): starting, stopping, updating, cleaning up.

## Safety rules: read these first

These rules are what keep a sample from reaching your real computer. The setup
scripts enforce most of them and **refuse to continue** if one is broken.

1. **Never mount a host folder into `secbox-vm`.** No `-v ~/something:/x`, no
   shared folders. Samples are streamed into the VM's own disk instead.
2. **Never use the WSL backend on Windows.** WSL always shares Windows folders and
   lets Linux programs start Windows programs (see [why Hyper-V](setup-windows.md#why-hyper-v-and-not-wsl)).
3. **Never skip the escape audit.** If `escape_audit.sh` reports any `FAIL`, do not
   run samples until it passes.
4. **Don't remove `--runtime=runsc`** or the hardening flags from the runner. Without
   gVisor, a kernel bug in the VM becomes the only thing between the sample and
   the VM.
5. **Keep samples in the VM.** Don't copy what a sample produced back to your host
   unless you know exactly what it is.
6. **Use a computer you can afford to wipe** for live malware work. The walls are
   strong, but the safest host is one with nothing valuable on it.

## Requirements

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

## How the isolation works

Every layer below must fail before a sample could touch your computer.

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

The reasoning behind each choice (why gVisor and not a full VM per sample, why
Podman, and so on) is in [Design choices](../concepts/design-choices.md).
