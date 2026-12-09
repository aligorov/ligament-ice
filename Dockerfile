FROM coturn/coturn:4.6.2-alpine

ARG VERSION=dev
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/aligorov/ligament-ice"

USER root
RUN apk add --no-cache ca-certificates python3 libcap-setcap \
    && setcap cap_net_bind_service=ep "$(command -v turnserver)"
COPY ice_db.py ice_probe.py start_ice.sh /opt/ligament-ice/
COPY turnserver.conf /etc/coturn/turnserver.conf
USER 65534:65534
ENTRYPOINT ["/bin/sh", "/opt/ligament-ice/start_ice.sh"]
