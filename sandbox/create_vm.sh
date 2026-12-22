#!/usr/bin/env bash
# Create the dedicated detonation VM with NO host folder mounts.
# The empty --volume "" is what removes Podman's default /Users, /private,
# /var/folders and ~/.config/containers mounts.
set -euo pipefail
VM="${SECBOX_VM:-secbox-vm}"
CPUS="${SECBOX_VM_CPUS:-4}"
MEM="${SECBOX_VM_MEM:-4096}"
DISK="${SECBOX_VM_DISK:-40}"

if podman machine inspect "$VM" >/dev/null 2>&1; then
  echo "[secbox] VM '$VM' already exists."
else
  echo "[secbox] creating '$VM' (no host mounts, rootful, ${CPUS}cpu/${MEM}MiB/${DISK}GiB)"
  podman machine init "$VM" --cpus "$CPUS" --memory "$MEM" --disk-size "$DISK" --rootful --volume ""
fi
echo "[secbox] start it with:  podman machine start $VM"
echo "[secbox] then provision: sandbox/vm_setup.sh"
