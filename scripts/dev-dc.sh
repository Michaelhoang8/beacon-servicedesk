#!/usr/bin/env bash
# Start a local lab domain controller without Docker (Ubuntu/Debian, needs root + `apt install samba winbind`).
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
export AD_DIR="${AD_DIR:-/tmp/beacon-ad}"
export ADMIN_PASSWORD="${ADMIN_PASSWORD:-Lab-Admin-Passw0rd!}"
export SVC_PASSWORD="${SVC_PASSWORD:-Lab-Svc-Beacon-2026!}"
RUN=0 "$here/deploy/dc/setup-dc.sh"
samba -s "$AD_DIR/etc/smb.conf"
for _ in $(seq 30); do
  if (exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null; then break; fi
  sleep 1
done
echo "DC ready. export AD_BIND_PASSWORD='$SVC_PASSWORD'"
