#!/bin/bash
set -e

DOMAIN="lab.internal"
REALM="LAB.INTERNAL"
DOMAIN_SHORT="LAB"
DC_HOSTNAME="dc1"
DATA_DIR="/var/lib/samba"

if [ ! -f "${DATA_DIR}/private/krb5.conf" ]; then
    samba-tool domain provision \
        --domain="${DOMAIN_SHORT}" \
        --realm="${REALM}" \
        --server-role=dc \
        --dns-backend=SAMBA_INTERNAL \
        --adminpass="${SAMBA_ADMIN_PASSWORD}" \
        --use-rfc2307

    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
fi

exec samba --foreground --no-process-group
