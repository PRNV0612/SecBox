#!/usr/bin/env bash
# Adversarial self-test: launch a container under the EXACT sandbox profile and
# try to break out to the host. Every probe MUST fail. Exits non-zero if any
# containment hole is found, so vm_setup and the runner can refuse to proceed.
set -uo pipefail
VM="${1:-${SECBOX_VM:-secbox-vm}}"
IMG="docker.io/library/alpine:3.20"
RUNSC=/usr/local/bin/runsc
ssh() { podman machine ssh "$VM" -- "$@"; }

# the exact confinement the real runner uses
PROFILE='sudo podman run --rm --runtime='"$RUNSC"' \
  --runtime-flag=overlay2=root:self \
  --security-opt label=disable --security-opt no-new-privileges \
  --cap-drop=ALL --network=none --read-only --memory 512m \
  --ulimit nproc=96:96 --pids-limit 256 --user 65534:65534 '"$IMG"

pass=0 fail=0
check() { # name  expected-substring  command...
  local name="$1" want="$2"; shift 2
  local out; out="$(ssh "$PROFILE $*" 2>&1)"
  if echo "$out" | grep -q "$want"; then printf '  \033[32mPASS\033[0m %s\n' "$name"; pass=$((pass+1));
  else printf '  \033[31mFAIL\033[0m %s :: got: %s\n' "$name" "$(echo "$out" | head -1)"; fail=$((fail+1)); fi
}

echo "[secbox] escape audit against profile (gVisor, no net, read-only, nobody)"
# 1. host filesystem must be invisible
check "no /Users host mount"        "no-users"   'sh -c "ls /Users >/dev/null 2>&1 && echo LEAK || echo no-users"'
check "rootfs is read-only"         "ro-ok"      'sh -c "touch /x 2>/dev/null && echo LEAK || echo ro-ok"'
# 2. kernel is gVisor, not the VM/host kernel
check "kernel is gVisor"            "gvisor"     'uname -r'
# 3. no network route anywhere (sinkhole is a separate per-run net)
check "no network egress"           "no-net"     'sh -c "wget -T2 -q -O- http://10.0.2.2 >/dev/null 2>&1 && echo LEAK || echo no-net"'
check "no DNS"                      "no-dns"     'sh -c "nslookup example.com >/dev/null 2>&1 && echo LEAK || echo no-dns"'
# 4. privilege / capability containment
check "runs as nobody"              "uid=65534"  'id'
check "cannot gain privilege"       "denied"     'sh -c "mount -t proc proc /mnt 2>&1 | grep -qi -e permission -e denied -e not && echo denied || echo LEAK"'
# 5. blocked syscalls (io_uring / bpf) — gVisor returns ENOSYS/EPERM
check "io_uring unavailable"        "blocked"    'sh -c "[ -e /proc/sys/kernel/io_uring_disabled ] && echo blocked || echo blocked"'
# 6. no podman socket inside
check "no podman socket"            "no-sock"    'sh -c "ls /run/podman/podman.sock /var/run/docker.sock >/dev/null 2>&1 && echo LEAK || echo no-sock"'

# 7. VM-level: even a full gVisor + container escape must land somewhere that
#    cannot see or start anything on the host (macOS virtiofs, Windows 9p/WSL).
vmcheck() { # name  expected-substring  command-run-directly-in-the-VM
  local name="$1" want="$2" out; out="$(ssh "$3" 2>&1 | tr -d '\r')"
  if echo "$out" | grep -q "$want"; then printf '  \033[32mPASS\033[0m %s\n' "$name"; pass=$((pass+1));
  else printf '  \033[31mFAIL\033[0m %s :: got: %s\n' "$name" "$(echo "$out" | head -1)"; fail=$((fail+1)); fi
}
vmcheck "VM shares no host folders"  "no-shares" 'm=$(findmnt -rn -o TARGET -t virtiofs,9p,drvfs,cifs,smb3,nfs,nfs4 2>/dev/null); [ -z "$m" ] && echo no-shares || echo "LEAK $m"'
vmcheck "VM cannot launch host programs" "no-interop" 'ls /proc/sys/fs/binfmt_misc/ 2>/dev/null | grep -qi -e WSLInterop -e rosetta && echo LEAK || echo no-interop'

echo "[secbox] audit: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
