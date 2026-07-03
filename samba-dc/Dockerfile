FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    samba \
    samba-ad-provision \
    samba-dsdb-modules \
    samba-vfs-modules \
    krb5-user \
    winbind \
    dnsutils \
    ldap-utils \
    && rm -rf /var/lib/apt/lists/*

COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 53/tcp 53/udp 88/tcp 88/udp 389/tcp 636/tcp 445/tcp

ENTRYPOINT ["/entrypoint.sh"]
