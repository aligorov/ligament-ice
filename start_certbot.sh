#!/bin/sh
set -eu

settings=$(python3 /opt/ligament-ice/ice_db.py certbot)
read -r DOMAIN EMAIL <<EOF
$settings
EOF
CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"
KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
trap 'exit 0' TERM INT

echo "[Certbot] Проверка сертификатов для $DOMAIN"
DELAY=900
while [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; do
    echo "[Certbot] Запуск первичного выпуска"
    if certbot certonly --standalone --agree-tos --non-interactive --no-eff-email \
        -m "$EMAIL" -d "$DOMAIN" --cert-name "$DOMAIN" --preferred-challenges http &&
        [ -s "$CERT" ] && [ -s "$KEY" ]; then
        break
    fi
    echo "[Certbot] Сертификат или ключ отсутствует. Следующая попытка через $DELAY с" >&2
    sleep "$DELAY" & wait $!
    DELAY=$((DELAY * 2))
    if [ "$DELAY" -gt 3600 ]; then DELAY=3600; fi
done

/bin/sh /opt/ligament-ice/cert_permissions.sh "$DOMAIN"
while :; do
    if ! certbot renew --quiet --cert-name "$DOMAIN" \
        --deploy-hook "/bin/sh /opt/ligament-ice/cert_permissions.sh '$DOMAIN' renewed"; then
        echo "[Certbot] Продление не удалось, повтор через 12 часов" >&2
    fi
    sleep 12h & wait $!
done
