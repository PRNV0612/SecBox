#!/usr/bin/env bash
# Create the internal sinkhole network + start the sinkhole container in the VM.
# The network is --internal: podman gives it no gateway, so nothing on it can
# reach the real internet even if a rule were missing.
set -euo pipefail
VM="${SECBOX_VM:-secbox-vm}"
NET=secbox-sink
SUBNET=10.188.0.0/16
SINK_IP=10.188.0.2
ssh() { podman machine ssh "$VM" -- "$1"; }

ssh "sudo podman network exists $NET || sudo podman network create --internal --subnet $SUBNET $NET"
ssh "sudo podman rm -f secbox-sinkhole 2>/dev/null; sudo mkdir -p /var/lib/secbox/sink"
# ship the sinkhole script into the VM
podman machine ssh "$VM" -- "sudo install -m0755 /dev/stdin /var/lib/secbox/sink/sinkhole.py" \
  < "$(dirname "$0")/sinkhole.py"
# root: the sinkhole binds privileged port 53 and reads the root-owned script
ssh "sudo podman run -d --name secbox-sinkhole --network ${NET}:ip=${SINK_IP} \
  --user 0:0 --restart=always --security-opt label=disable \
  -v /var/lib/secbox/sink:/sink:ro \
  localhost/secbox-runner:latest python3 /sink/sinkhole.py ${SINK_IP}"
echo "[secbox] sinkhole up on $SINK_IP ($NET, internal)"
