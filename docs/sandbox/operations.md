# Operations

| Task | Command |
|---|---|
| Start the sandbox | `podman machine stop podman-machine-default` then `podman machine start secbox-vm` |
| Stop it and go back to your normal Podman VM | `podman machine stop secbox-vm` then `podman machine start podman-machine-default` |
| Re-check containment (do this after any Podman or OS update) | `sandbox/escape_audit.sh` |
| See which VM is running | `podman machine list` |
| Rebuild the runner image (after editing `sandbox/runner/`) | the `build_image` command from [setup step 6](setup-macos.md#step-6--build-the-runner-image) |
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
