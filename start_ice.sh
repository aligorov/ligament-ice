#!/bin/sh
set -eu

DB=/var/lib/ligament-ice/ice.sqlite3
settings=$(python3 /opt/ligament-ice/ice_db.py coturn "$DB")
read -r domain external_ip auth_mode user_quota total_quota max_bps bps_capacity tls_port turn_port <<EOF
$settings
EOF

CERTS=/etc/coturn/certs
chain="$CERTS/live/$domain/fullchain.pem"
key="$CERTS/live/$domain/privkey.pem"
waited=0
while [ ! -s "$chain" ] || [ ! -s "$key" ] || [ ! -r "$key" ]; do
    if [ "$waited" -ge 45 ]; then
        echo "ICE: сертификат или доступный ключ отсутствует" >&2
        exit 1
    fi
    sleep 3
    waited=$((waited + 3))
done

server_pid=$$
marker="$CERTS/.renewed-$domain"
(
    last=
    while sleep 60; do
        current=$(stat -c '%i:%Y' "$marker" 2>/dev/null || true)
        if [ -n "$current" ] && [ "$current" != "$last" ]; then
            kill -USR2 "$server_pid" || exit
            last=$current
        fi
    done
) &

set -- -c /etc/coturn/turnserver.conf --pidfile=/tmp/turnserver.pid \
    --realm="$domain" --userdb="$DB" --cert="$chain" --pkey="$key" \
    --user-quota="$user_quota" --total-quota="$total_quota" \
    --max-bps="$max_bps" --bps-capacity="$bps_capacity" \
    --tls-listening-port="$tls_port" --listening-port="$turn_port"
if [ "$auth_mode" = rest ]; then
    set -- "$@" --use-auth-secret
else
    set -- "$@" --lt-cred-mech
fi
if [ "$external_ip" != - ]; then
    set -- "$@" --external-ip="$external_ip"
fi
exec turnserver "$@"
