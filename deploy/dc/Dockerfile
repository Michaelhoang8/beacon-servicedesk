# Lab Active Directory domain controller (Samba AD DC) for prairieridge.lan.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      samba samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user ldb-tools openssl \
 && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* && rm -f /etc/samba/smb.conf
COPY setup-dc.sh /usr/local/bin/setup-dc.sh
ENV AD_DIR=/var/lib/beacon-ad AD_INTERFACES="lo eth0"
VOLUME /var/lib/beacon-ad
EXPOSE 389 636 88
HEALTHCHECK --interval=5s --timeout=3s --start-period=120s --retries=40 CMD bash -c 'test -f /var/lib/beacon-ad/public/ca.pem && </dev/tcp/127.0.0.1/636' || exit 1
CMD ["/usr/local/bin/setup-dc.sh"]
