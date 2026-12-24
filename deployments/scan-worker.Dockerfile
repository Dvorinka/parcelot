# Hardened scan-worker image.
#
# Runtime capabilities: network egress only to the Parcelot control plane
# (PARCELOT_SCAN_WORKER_SERVER; legacy HEXU_SCAN_WORKER_SERVER is also
# accepted). Scanners run as the unprivileged hexu user inside the worker's
# own sandbox helper (hexu-sandbox, bubblewrap when available on the host).
# No provider credentials are baked in; the worker token is supplied at
# runtime via PARCELOT_SCAN_WORKER_TOKEN (legacy HEXU_SCAN_WORKER_TOKEN also
# accepted).
#
# Scanner binaries (osv-scanner, syft, grype, trivy) are intentionally NOT
# copied: operators either mount pinned, checksum-verified scanner binaries
# read-only at the paths named by PARCELOT_SCAN_WORKER_*_PATH (legacy
# HEXU_SCAN_WORKER_*_PATH also accepted), or build a variant image pinning
# them with verified checksums. The worker fails closed with a clear error
# when a configured scanner is missing.
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu-scan-worker ./cmd/hexu-scan-worker && \
    CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/hexu-sandbox ./cmd/hexu-sandbox

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata bubblewrap && \
    adduser -D -u 10001 hexu && \
    mkdir -p /var/lib/hexu/work && chown -R hexu:hexu /var/lib/hexu
USER hexu
COPY --from=builder --chmod=0755 /out/hexu-scan-worker /usr/local/bin/hexu-scan-worker
COPY --from=builder --chmod=0755 /out/hexu-sandbox /usr/local/bin/hexu-sandbox
ENV PARCELOT_SCAN_WORKER_SANDBOX=/usr/local/bin/hexu-sandbox \
    PARCELOT_SCAN_WORKER_WORK_DIR=/var/lib/hexu/work
ENTRYPOINT ["/usr/local/bin/hexu-scan-worker"]
