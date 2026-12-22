#!/usr/bin/env bash
# Provision secbox-vm for malware detonation. Run ON the Mac host; it drives the
# VM over `podman machine ssh`. Idempotent: safe to re-run.
#
# Guarantees enforced here (and re-checked by escape_audit):
#   * the VM shares NO folder with macOS (no virtiofs mounts)
#   * Rosetta / host binfmt translation is not exposed
#   * the VM kernel has io_uring and unprivileged eBPF disabled
#   * containers run under gVisor (runsc), rootful, so cgroup limits apply
#   * a firewall drops sandbox traffic to anything but the sinkhole
set -euo pipefail

VM="${SECBOX_VM:-secbox-vm}"
GVISOR_RELEASE="20261214"
say() { printf '\033[1;36m[secbox]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[secbox] FATAL:\033[0m %s\n' "$*" >&2; exit 1; }

command -v podman >/dev/null || die "podman not found on host"
# python3 on macOS/Linux; on Windows (Git Bash) it is usually `python` or `py`
PY="$(command -v python3 || command -v python || command -v py || true)"
[ -n "$PY" ] || die "python not found on host"
podman machine inspect "$VM" >/dev/null 2>&1 || die "VM '$VM' does not exist; create it with sandbox/create_vm.sh"

# ---- 1. refuse to provision a VM that can see the host filesystem ------------
mounts="$(podman machine inspect "$VM" | "$PY" -c 'import json,sys;d=json.load(sys.stdin)[0];print(d.get("Mounts") or "")' | tr -d '\r')"
[ -z "$mounts" ] || die "VM '$VM' has host mounts: $mounts -- recreate it with --volume \"\" (sandbox/create_vm.sh)"

podman machine list --format '{{.Name}} {{.Running}}' | tr -d '\r' | grep -q "^$VM true" || die "start the VM first: podman machine start $VM"

ssh() { podman machine ssh "$VM" -- "$@"; }
push() { podman machine ssh "$VM" -- "sudo tee $1 >/dev/null"; }  # stdin -> file in VM

# ---- 1b. check from INSIDE the VM too ---------------------------------------
# Podman's own mount list misses shares made by the hypervisor itself. WSL2 in
# particular always mounts Windows folders over 9p (/mnt/c, /usr/lib/wsl/...)
# and lets Linux processes launch Windows .exe files (WSLInterop). Either would
# hand an escaped sample the host, so both are fatal.
shares="$(ssh 'findmnt -rn -o TARGET,FSTYPE -t virtiofs,9p,drvfs,cifs,smb3,nfs,nfs4 2>/dev/null || true' | tr -d '\r')"
[ -z "$shares" ] || die "VM '$VM' can see host folders from inside: $(echo "$shares" | tr '\n' ' ')-- on Windows use the Hyper-V provider, not WSL (see docs/sandbox/setup-windows.md)"
ssh 'ls /proc/sys/fs/binfmt_misc/ 2>/dev/null' | tr -d '\r' | grep -qi '^WSLInterop' \
  && die "VM '$VM' has WSL interop (it can launch Windows programs). Use the Hyper-V provider (see docs/sandbox/setup-windows.md)."

# ---- 2. VM kernel hardening (persisted sysctls) -----------------------------
say "hardening VM kernel"
cat <<'SYSCTL' | push /etc/sysctl.d/99-secbox.conf
kernel.io_uring_disabled = 2
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
net.ipv4.ip_forward = 0
SYSCTL
ssh 'sudo sysctl -p /etc/sysctl.d/99-secbox.conf >/dev/null' || true

# ---- 3. remove any host-translation / rosetta binfmt ------------------------
ssh 'ls /proc/sys/fs/binfmt_misc/ 2>/dev/null | grep -i rosetta' >/dev/null 2>&1 \
  && { say "disabling rosetta binfmt"; ssh 'echo -1 | sudo tee /proc/sys/fs/binfmt_misc/rosetta >/dev/null' || true; } \
  || true

# ---- 4. install gVisor (checksum-verified) ----------------------------------
if ! ssh 'test -x /usr/local/bin/runsc'; then
  say "installing gVisor $GVISOR_RELEASE"
  arch="$(ssh uname -m | tr -d '\r')"
  ssh "set -e; cd /tmp; U=https://storage.googleapis.com/gvisor/releases/release/$GVISOR_RELEASE/$arch; \
       curl -fsSLO \$U/gvisor.tar.bz2; curl -fsSLO \$U/gvisor.tar.bz2.sha512; \
       sha512sum -c gvisor.tar.bz2.sha512; tar -xjf gvisor.tar.bz2; \
       sudo install -m755 runsc /usr/local/bin/runsc; \
       sudo mkdir -p /usr/local/bin/gvisor-bin; sudo cp -a gvisor-bin/. /usr/local/bin/gvisor-bin/"
fi
ssh '/usr/local/bin/runsc --version | head -1'

# ---- 5. register the runsc OCI runtime with rootful podman -------------------
say "registering runsc runtime"
cat <<'CONF' | push /etc/containers/containers.conf.d/secbox-runsc.conf
[engine.runtimes]
runsc = ["/usr/local/bin/runsc"]
CONF
# gVisor flags SecBox passes via --runtime-flag at run time (documented here):
#   --overlay2=root:self    writable overlay stays inside the sentry (nothing to VM disk)
#   file access always goes through gVisor's gofer process; the VM shares no host
#   folders, so the gofer can only reach the read-only sample and the container rootfs.
#   (directfs is left at gVisor's default: --directfs=false crashes on ARM/applehv.)

# ---- 6. VM-side firewall: sandbox nets may reach ONLY the sinkhole -----------
say "installing sandbox egress firewall"
# Default-accept so image builds/pulls on normal podman networks still work;
# the sample subnet (10.188.0.0/16) may talk only within itself (the sinkhole),
# never egress. Detonation also uses --network=none or an --internal network,
# which has no gateway at all, so this rule is defense-in-depth.
cat <<'NFT' | push /etc/nftables/secbox.nft
table inet secbox {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr 10.188.0.0/16 ip daddr != 10.188.0.0/16 drop
  }
}
NFT
ssh 'sudo nft -f /etc/nftables/secbox.nft 2>/dev/null || true'

# ---- 7. workspace that lives on the VM disk, never on the Mac ----------------
ssh 'sudo mkdir -p /var/lib/secbox/samples /var/lib/secbox/runs && sudo chmod 700 /var/lib/secbox'

say "secbox-vm provisioned. Running escape audit..."
dir="$(cd "$(dirname "$0")" && pwd)"
bash "$dir/escape_audit.sh" "$VM" || die "escape audit FAILED -- do not run samples"
say "OK: VM hardened, gVisor ready, no host exposure."
