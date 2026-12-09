#!/usr/bin/env bash
# Provision isolated unprivileged LXC test matrix (CT 251-255) on ovh-pve vmbr1 (10.20.0.51-55).
# Safe & idempotent: never modifies existing VMs/CTs, host firewall, or vmbr1/NAT config.
set -euo pipefail

declare -A CT_HOST=(
  [251]="ut-deb12"
  [252]="ut-deb13"
  [253]="ut-rocky9"
  [254]="ut-rocky10"
  [255]="ut-alpine"
)
declare -A CT_TPL=(
  [251]="local:vztmpl/debian-12-standard_12.12-1_amd64.tar.zst"
  [252]="local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst"
  [253]="local:vztmpl/rockylinux-9-default_20240912_amd64.tar.xz"
  [254]="local:vztmpl/rockylinux-10-default_20251001_amd64.tar.xz"
  [255]="local:vztmpl/alpine-3.24-default_20261105_amd64.tar.xz"
)
declare -A CT_IP=(
  [251]="10.20.0.51/24"
  [252]="10.20.0.52/24"
  [253]="10.20.0.53/24"
  [254]="10.20.0.54/24"
  [255]="10.20.0.55/24"
)

for ctid in 251 252 253 254 255; do
  if sudo /usr/sbin/pct status "$ctid" >/dev/null 2>&1; then
    echo "[CT $ctid] already exists (${CT_HOST[$ctid]})"
  else
    echo "[CT $ctid] creating ${CT_HOST[$ctid]} (${CT_IP[$ctid]}) from ${CT_TPL[$ctid]}..."
    sudo /usr/sbin/pct create "$ctid" "${CT_TPL[$ctid]}" \
      --hostname "${CT_HOST[$ctid]}" \
      --cores 1 \
      --memory 1024 \
      --swap 512 \
      --storage zfs-data \
      --rootfs "zfs-data:4" \
      --unprivileged 1 \
      --features "nesting=1" \
      --net0 "name=eth0,bridge=vmbr1,ip=${CT_IP[$ctid]},gw=10.20.0.1" \
      --nameserver "10.20.0.1" \
      --onboot 0
  fi

  status="$(sudo /usr/sbin/pct status "$ctid" | awk '{print $2}')"
  if [ "$status" != "running" ]; then
    echo "[CT $ctid] starting..."
    sudo /usr/sbin/pct start "$ctid"
  fi
done

echo "Waiting for CTs to finish boot..."
sleep 6
sudo /usr/sbin/pct list
