# Set up the sandbox on macOS

This is the tested path. Run every command from the folder you cloned SecBox into,
with SecBox already [installed](../getting-started/install.md).

```bash
cd SecBox
```

## Step 1 — Install Podman

```bash
brew install podman
podman --version     # 5.0 or newer
```

If you've never used Podman before, you don't need to run `podman machine init`
yourself: the next step creates the only VM SecBox needs.

## Step 2 — Create the dedicated VM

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

## Step 3 — Start it

Podman on macOS runs **one VM at a time**. If your default VM is running, stop it first:

```bash
podman machine stop podman-machine-default
```

```bash
podman machine start secbox-vm
```

## Step 4 — Provision and harden the VM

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

## Step 5 — Check the escape audit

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

## Step 6 — Build the runner image

The runner image is the "fake ordinary server" that samples run in: a small
Linux system with common tools, a normal-looking user, and decoy documents that
ransomware-like behaviour can be observed on.

```bash
.venv/bin/python -c "from secbox.dynamic.runner import Sandbox; Sandbox().build_image('sandbox/runner')"
```

The build happens **inside the VM**. Your Mac only streams the build files in.

## Step 7 — (Optional) Start the network sinkhole

Without the sinkhole, samples have **no network at all**. With it, they get a fake
network where every DNS name resolves to the sinkhole, which records what the
sample tried to contact. There's still no route to the real internet.

```bash
sandbox/sinkhole/start_sinkhole.sh
```

It runs on an `--internal` Podman network (`10.188.0.0/16`, sinkhole at `10.188.0.2`)
that has no gateway, and the firewall from step 4 blocks it as a second layer.

## Step 8 — Smoke test

```bash
.venv/bin/python -c "
from secbox.dynamic.runner import Sandbox
r = Sandbox().run_command(['sh', '-c', 'echo hello from the sandbox; ls /home/deploy'])
print('exit', r.exit_code, '| behaviours:', [b['behaviour'] for b in r.behaviours])
print(r.stdout.splitlines()[0])   # stdout also carries gVisor's boot log after the program output
"
```

You should see `exit 0`, the `hello` line, and `behaviours: ['benign_activity']`.

That's it. Next: [detonate a file](usage.md).
