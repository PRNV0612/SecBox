# Set up the sandbox on Windows

> ⚠️ **Not yet tested.** SecBox was built and verified on macOS. The Windows steps
> follow the same design, and the scripts include Windows-specific safety checks,
> but nobody has run them end to end on Windows yet. The scripts refuse to run if
> the VM can see host folders, so a wrong step should fail safely rather than
> expose your machine. Still, **run the escape audit and read every line**.

## Why Hyper-V and not WSL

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

## Step 1 — Enable Hyper-V

Open **PowerShell as Administrator**:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```

Restart when asked.

## Step 2 — Install the tools

In PowerShell:

```powershell
winget install -e --id RedHat.Podman
winget install -e --id Git.Git
winget install -e --id Python.Python.3.12
```

Then close and reopen your terminal so the new commands are on your `PATH`.

Then [install SecBox](../getting-started/install.md) itself, if you haven't yet.

> **Line endings:** the repository's `.gitattributes` keeps the `.sh` scripts in
> Unix (LF) format. If you see `$'\r': command not found`, your copy was converted
> to Windows line endings: delete it and clone again with
> `git -c core.autocrlf=false clone <repo-url>`.

## Step 3 — Create and start the VM with Hyper-V

Hyper-V VMs must be created and started from an **Administrator** terminal. Open
**Git Bash → right-click → Run as administrator**, then:

```bash
cd /c/path/to/SecBox     # the folder you cloned into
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

## Step 4 — Provision, audit, build, sinkhole

Still in the Administrator Git Bash, these are the same as on macOS:

```bash
sandbox/vm_setup.sh
sandbox/escape_audit.sh
.venv/Scripts/python -c "from secbox.dynamic.runner import Sandbox; Sandbox().build_image('sandbox/runner')"
sandbox/sinkhole/start_sinkhole.sh
```

Check that the audit shows **`11 passed, 0 failed`**, especially the last two lines
(`VM shares no host folders`, `VM cannot launch host programs`).

## Step 5 — Smoke test

```bash
.venv/Scripts/python -c "from secbox.dynamic.runner import Sandbox; r = Sandbox().run_command(['sh','-c','echo hello; ls /home/deploy']); print(r.exit_code, [b['behaviour'] for b in r.behaviours])"
```

> **Microsoft Defender** may quarantine malware samples as soon as they touch your
> disk. That's Defender working correctly. Serious malware work belongs on a
> dedicated, wipeable analysis machine rather than on a computer you also use for
> everything else.

Next: [detonate a file](usage.md). Day-to-day commands are the same as on macOS
([Operations](operations.md)), run from the Administrator Git Bash.
