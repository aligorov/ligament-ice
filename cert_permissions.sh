#!/bin/sh
set -eu

domain=$1
root=/etc/letsencrypt
chown 0:65534 "$root/live" "$root/archive" "$root/live/$domain" "$root/archive/$domain"
chmod 750 "$root/live" "$root/archive" "$root/live/$domain" "$root/archive/$domain"
chown 0:65534 "$root/archive/$domain"/privkey*.pem
chmod 640 "$root/archive/$domain"/privkey*.pem

if [ "${2:-}" = renewed ]; then
    marker=$(mktemp "$root/.renewed-$domain.XXXXXX")
    mv -f "$marker" "$root/.renewed-$domain"
fi
