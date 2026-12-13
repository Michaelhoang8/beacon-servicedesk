#!/bin/sh
# Provision the lab Active Directory domain (Samba AD DC) on first start, then run the DC in the foreground.
#   - domain prairieridge.lan / PRAIRIE, password + lockout policy
#   - OU=Prairie Ridge with a Service Accounts OU and the svc-beacon service account
#   - least-privilege delegation: svc-beacon gets full control of OU=Prairie Ridge only
#     (it can create, reset and disable users there, but cannot touch Domain Admins)
#   - svc-sso: a plain account with no extra rights, which the SSO provider uses to read the directory
#   - a lab certificate authority and an LDAPS certificate with proper names, so clients can verify
#     the DC instead of skipping TLS checks. The CA is published at $AD_DIR/public/ca.pem.
# Env: AD_DIR, ADMIN_PASSWORD, SVC_PASSWORD, SSO_PASSWORD (default SVC_PASSWORD), AD_INTERFACES (default lo),
#      SAMBA_TOOL, RUN (1 = exec samba)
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
  # shellcheck disable=SC2086
  $SAMBA_TOOL user create svc-sso "${SSO_PASSWORD:-$SVC_PASSWORD}" --userou="OU=Service Accounts,OU=Prairie Ridge" \
    --description="SSO provider directory reads (no delegated rights)" $H >/dev/null
  # shellcheck disable=SC2086
  $SAMBA_TOOL user setexpiry svc-sso --noexpiry $H >/dev/null

  # Lab CA + LDAPS certificate naming every way clients reach this DC
  tls="$AD_DIR/private/labtls"
  mkdir -p "$tls" "$AD_DIR/public"
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/O=Prairie Ridge Engineering/CN=Prairie Ridge Lab CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$tls/ca.key" -out "$tls/ca.pem" 2>/dev/null
  openssl req -newkey rsa:3072 -nodes -subj "/O=Prairie Ridge Engineering/CN=dc01.prairieridge.lan" \
    -keyout "$tls/dc.key" -out "$tls/dc.csr" 2>/dev/null
  printf 'subjectAltName=DNS:dc01.prairieridge.lan,DNS:dc01,DNS:dc,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' > "$tls/ext.cnf"
  openssl x509 -req -in "$tls/dc.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 825 \
    -extfile "$tls/ext.cnf" -out "$tls/dc.pem" 2>/dev/null
  chmod 600 "$tls/ca.key" "$tls/dc.key"
  cp "$tls/ca.pem" "$AD_DIR/public/ca.pem"
  chmod 755 "$AD_DIR" "$AD_DIR/public" && chmod 644 "$AD_DIR/public/ca.pem"
  printf '\ttls enabled = yes\n\ttls keyfile = %s/dc.key\n\ttls certfile = %s/dc.pem\n\ttls cafile = %s/ca.pem\n' \
    "$tls" "$tls" "$tls" > "$tls/smb.inc"
  sed -i "/^\[global\]/r $tls/smb.inc" "$AD_DIR/etc/smb.conf"
  touch "$AD_DIR/.provisioned"
  echo "provisioned $REALM in $AD_DIR"
fi

if [ "${RUN:-1}" = 1 ]; then
  exec samba -i -M single -s "$AD_DIR/etc/smb.conf"
fi
