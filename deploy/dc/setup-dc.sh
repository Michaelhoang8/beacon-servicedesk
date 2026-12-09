#!/bin/sh
# Provision the lab Active Directory domain (Samba AD DC) on first start, then run the DC in the foreground.
#   - domain prairieridge.lan / PRAIRIE, password + lockout policy
#   - OU=Prairie Ridge with a Service Accounts OU and the svc-beacon service account
#   - least-privilege delegation: svc-beacon gets full control of OU=Prairie Ridge only
#     (it can create, reset and disable users there, but cannot touch Domain Admins)
# Env: AD_DIR, ADMIN_PASSWORD, SVC_PASSWORD, AD_INTERFACES (default lo), SAMBA_TOOL, RUN (1 = exec samba)
set -eu
AD_DIR="${AD_DIR:-/var/lib/beacon-ad}"
SAMBA_TOOL="${SAMBA_TOOL:-samba-tool}"
REALM=PRAIRIERIDGE.LAN
BASE="DC=prairieridge,DC=lan"
: "${ADMIN_PASSWORD:?set ADMIN_PASSWORD}"
: "${SVC_PASSWORD:?set SVC_PASSWORD}"
H="-H $AD_DIR/private/sam.ldb"

if [ ! -f "$AD_DIR/.provisioned" ]; then
  # start clean if an earlier attempt died half-way
  mkdir -p "$AD_DIR" && find "$AD_DIR" -mindepth 1 -delete
  $SAMBA_TOOL domain provision --targetdir="$AD_DIR" --realm="$REALM" --domain=PRAIRIE \
    --server-role=dc --dns-backend=NONE --use-rfc2307 --host-name=dc01 \
    --adminpass="$ADMIN_PASSWORD" --option="interfaces=${AD_INTERFACES:-lo}" --option="bind interfaces only=yes" >/dev/null
  # shellcheck disable=SC2086
  $SAMBA_TOOL domain passwordsettings set $H --complexity=on --min-pwd-length=12 \
    --account-lockout-threshold=5 --account-lockout-duration=15 --reset-account-lockout-after=15 >/dev/null
  # shellcheck disable=SC2086
  $SAMBA_TOOL ou add "OU=Prairie Ridge" $H >/dev/null
  # shellcheck disable=SC2086
  $SAMBA_TOOL ou add "OU=Service Accounts,OU=Prairie Ridge" $H >/dev/null
  # shellcheck disable=SC2086
  $SAMBA_TOOL user create svc-beacon "$SVC_PASSWORD" --userou="OU=Service Accounts,OU=Prairie Ridge" \
    --description="Beacon service desk automation (delegated to OU=Prairie Ridge)" $H >/dev/null
  # shellcheck disable=SC2086
  $SAMBA_TOOL user setexpiry svc-beacon --noexpiry $H >/dev/null
  # shellcheck disable=SC2086
  sid=$($SAMBA_TOOL user show svc-beacon --attributes=objectSid $H | awk '/^objectSid/{print $2}')
  # shellcheck disable=SC2086
  $SAMBA_TOOL dsacl set $H --objectdn="OU=Prairie Ridge,$BASE" --sddl="(A;CI;GA;;;$sid)" >/dev/null
  touch "$AD_DIR/.provisioned"
  echo "provisioned $REALM in $AD_DIR"
fi

if [ "${RUN:-1}" = 1 ]; then
  exec samba -i -M single -s "$AD_DIR/etc/smb.conf"
fi
