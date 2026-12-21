FROM coturn/coturn:4.19.2-alpine@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01

ARG VERSION=dev
ARG BUILD_DATE=unknown
ARG REVISION=unknown
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/aligorov/ligament-ice"

USER root
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates python3 libcap-setcap \
    && setcap cap_net_bind_service=ep "$(command -v turnserver)"
COPY ice_db.py ice_probe.py start_ice.sh /opt/ligament-ice/
RUN chmod 0755 /opt/ligament-ice/ice_db.py \
    && ln -s /opt/ligament-ice/ice_db.py /usr/local/bin/ligament-ice
COPY turnserver.conf /etc/coturn/turnserver.conf
USER 65534:65534
ENTRYPOINT ["/bin/sh", "/opt/ligament-ice/start_ice.sh"]
