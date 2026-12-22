# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `secbox-vm is not running` | The VM is stopped, or your default VM is running instead | `podman machine stop podman-machine-default && podman machine start secbox-vm` |
| `FATAL: VM 'secbox-vm' has host mounts` | The VM was created without `--volume ""` | `podman machine rm secbox-vm`, then `sandbox/create_vm.sh` |
| `FATAL: … can see host folders from inside` (Windows) | The VM is running under WSL | Recreate it with `CONTAINERS_MACHINE_PROVIDER=hyperv` ([Windows setup](setup-windows.md)) |
| `FATAL: … has WSL interop` | Same: WSL backend | Same fix |
| Escape audit shows a `FAIL` | Something in the isolation is broken | **Stop.** Don't run samples. Recreate the VM; if it still fails, check the Podman version |
| gVisor crashes at start with `directfs` errors | `--directfs=false` doesn't work on Apple Silicon | Don't add that flag; SecBox leaves it at gVisor's default |
| Sinkhole won't start: permission denied on `/sink` | SELinux blocking the mount | The script already passes `--security-opt label=disable`; make sure you're running the current script |
| Image build fails to download packages | A firewall rule is too strict | SecBox's firewall only blocks the sandbox subnet; check you haven't added a `policy drop` rule |
| Commands with `&&` or `|` misbehave over `podman machine ssh` | `podman machine ssh` joins arguments with spaces | Pass the remote script as **one** argument, as `runner.py` does |
| `$'\r': command not found` (Windows) | Scripts were converted to Windows line endings | Re-clone with `git -c core.autocrlf=false clone …` |
| Sample "does nothing" | It may need arguments, more time, or the network, or it's evading | Try `argv=[…]`, a longer `timeout_s`, `network="sinkhole"`, or the differential re-run |
| ARM vs x86 binary won't run | The VM's CPU architecture doesn't match the sample | Use a VM of the matching architecture; static analysis still works |

Static-analysis and web UI problems are covered in [Static analysis UI](../static-analysis/web-ui.md#troubleshooting).
