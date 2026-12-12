# Stage 1: Build & Test Go binary + fetch free GeoIP Country MMDB
FROM golang:1.24-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG SKIP_TESTS=false

WORKDIR /src

RUN apk add --no-cache ca-certificates curl gzip

# Download bundled free Country MMDB (IPv4 + IPv6, no API key needed)
# Tries DB-IP Lite (current month -> previous month), falls back to IPLocate GitHub
RUN YM=$(date -u +%Y-%m) && \
    PREV_YM=$(awk -v y="$(date -u +%Y)" -v m="$(date -u +%m)" 'BEGIN { m=m+0; if (m==1) printf "%04d-12", y-1; else printf "%04d-%02d", y, m-1 }') && \
    echo "Fetching GeoIP MMDB (${YM} / fallback ${PREV_YM} / IPLocate)..." && \
    ( \
      curl -fsSL --retry 2 --max-time 60 "https://download.db-ip.com/free/dbip-country-lite-${YM}.mmdb.gz" | gunzip > /tmp/default-geoip.mmdb || \
      curl -fsSL --retry 2 --max-time 60 "https://download.db-ip.com/free/dbip-country-lite-${PREV_YM}.mmdb.gz" | gunzip > /tmp/default-geoip.mmdb || \
      curl -fsSL --retry 2 --max-time 60 "https://github.com/iplocate/ip-address-databases/raw/main/ip-to-country/ip-to-country.mmdb" -o /tmp/default-geoip.mmdb \
    ) && \
    test -s /tmp/default-geoip.mmdb && \
    ls -lh /tmp/default-geoip.mmdb

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# Run static analysis and unit/integration/security tests on local builds
# (CI runs the full -race test suite natively before multi-arch Docker builds)
RUN if [ "$SKIP_TESTS" != "true" ]; then \
      go vet ./... && TEST_GEOIP_DB=/tmp/default-geoip.mmdb go test -v ./...; \
    fi

# Build static binary for target OS/arch (linux/amd64, linux/arm64)
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/easy-geoblock-proxy ./cmd/server

# Stage 2: Minimal runtime image
FROM alpine:3.21

LABEL org.opencontainers.image.title="X-Easy Geoblocking Proxy" \
      org.opencontainers.image.description="Lightweight self-hosted HTTP/HTTPS Geo-blocking proxy with Web UI and automatic Let's Encrypt bypass" \
      org.opencontainers.image.source="https://github.com/JCDentonEnjoyer/x-easy-geolocation-proxy" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates tzdata && \
    mkdir -p /app /data

WORKDIR /app

COPY --from=builder /out/easy-geoblock-proxy /app/easy-geoblock-proxy
COPY --from=builder /tmp/default-geoip.mmdb /app/default-geoip.mmdb

ENV HTTP_PORT=80 \
    HTTPS_PORT=443 \
    UI_PORT=8181 \
    DATA_DIR=/data \
    DEFAULT_GEOIP_DB=/app/default-geoip.mmdb \
    TZ=UTC

EXPOSE 80 443 8181

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/app/easy-geoblock-proxy", "--healthcheck"]

ENTRYPOINT ["/app/easy-geoblock-proxy"]
