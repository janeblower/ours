# Images for the end-to-end testbed. Every target shares the same base so that scenarios can
# rely on the same tools in every container.

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS base
RUN apk add --no-cache busybox-extras curl iproute2 iperf3 nftables openssl python3 socat

FROM base AS sing-box
# The official image is built with every tag of release/DEFAULT_BUILD_TAGS_OTHERS on musl,
# so the binary runs as is on the Alpine base.
COPY --from=ghcr.io/sagernet/sing-box:v1.14.4@sha256:0788ffbddab2c68a99a2dd4780bbc50902f159af6f589df3ee74a8389d278279 \
	/usr/local/bin/sing-box /usr/local/bin/sing-box

FROM base AS xray
ARG XRAY_VERSION=v26.11.9
ARG XRAY_SHA256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
RUN wget -qO /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/Xray-linux-64.zip && \
	echo "$XRAY_SHA256  /tmp/xray.zip" | sha256sum -c - && \
	unzip -q /tmp/xray.zip xray -d /usr/local/bin && \
	rm /tmp/xray.zip

# Our binary is built on the host and mounted at /usr/local/bin/ours. Xray and sing-box run
# beside it as peers in interop scenarios.
FROM base AS ours
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=sing-box /usr/local/bin/sing-box /usr/local/bin/sing-box
