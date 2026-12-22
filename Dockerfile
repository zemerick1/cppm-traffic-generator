# Cue demo image. eapol_test is built here and not committed (hostap is GPL).
# PEAP, EAP-TLS, and TEAP need it. PAP, CHAP, MAC-auth, and TACACS+ are Python.
# TEAP is off in the upstream defconfig. wpa_supplicant 2.12 speaks RFC 9930,
# which ClearPass (RFC 7170) may reject. EAP-TLS does not have that split.

FROM python:3.12-slim-bookworm AS eapol

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        libnl-3-dev \
        libnl-genl-3-dev \
        libnl-route-3-dev \
        libssl-dev \
        pkg-config \
        wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN set -eux; \
    if ! wget -O wpa.tar.gz https://w1.fi/releases/wpa_supplicant-2.12.2.tar.gz; then \
      wget -O wpa.tar.gz https://w1.fi/releases/wpa_supplicant-2.11.tar.gz; \
    fi; \
    tar -xzf wpa.tar.gz; \
    cd wpa_supplicant-*/wpa_supplicant; \
    cp defconfig .config; \
    # 2.12 enables the D-Bus control interface. eapol_test does not use it.
    # Make treats any non-empty value as on, so the lines are commented out.
    sed -i \
      -e 's/^CONFIG_CTRL_IFACE_DBUS_NEW=y/# CONFIG_CTRL_IFACE_DBUS_NEW=y/' \
      -e 's/^CONFIG_CTRL_IFACE_DBUS_INTRO=y/# CONFIG_CTRL_IFACE_DBUS_INTRO=y/' \
      .config; \
    printf '\nCONFIG_EAPOL_TEST=y\nCONFIG_EAP_TEAP=y\n' >> .config; \
    make -j"$(nproc)" eapol_test; \
    cp eapol_test /usr/local/bin/eapol_test

FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        openssl \
        libnl-3-200 \
        libnl-genl-3-200 \
        libnl-route-3-200 \
        libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /opt/cue --shell /usr/sbin/nologin cue

COPY --from=eapol /usr/local/bin/eapol_test /usr/local/bin/eapol_test
COPY app/ /opt/cue/

WORKDIR /opt/cue
USER cue
EXPOSE 8080
ENV PORT=8080 \
    PYTHONUNBUFFERED=1 \
    EAPOL_TEST=/usr/local/bin/eapol_test

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health')"

CMD ["python", "server.py"]
