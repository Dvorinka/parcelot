# Hardened scan-worker image.
#
# Runtime capabilities: network egress only to the Parcelot control plane
# (PARCELOT_SCAN_WORKER_SERVER). Scanners run as the unprivileged parcelot user
# inside the worker's own sandbox helper (parcelot-sandbox, bubblewrap when
# available on the host). No provider credentials are baked in; the worker token
# is supplied at runtime via PARCELOT_SCAN_WORKER_TOKEN.
#
# Scanner binaries (osv-scanner, syft, grype, trivy) are intentionally NOT
# copied: operators either mount pinned, checksum-verified scanner binaries
# read-only at the paths named by PARCELOT_SCAN_WORKER_*_PATH, or build a
# variant image pinning them with verified checksums. The worker fails closed
# with a clear error when a configured scanner is missing.
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG PARCELOT_VERSION=2.3.1
ARG PARCELOT_COMMIT=
ARG PARCELOT_BUILD_TIME=
RUN set -eu; \
    VERSION="${PARCELOT_VERSION:-2.3.1}"; \
    COMMIT="${PARCELOT_COMMIT:-}"; \
    if [ -z "${COMMIT}" ] && [ -f .git/HEAD ]; then \
      HEAD_VAL="$(tr -d ' \r\n' < .git/HEAD)"; \
      case "${HEAD_VAL}" in \
        ref:*) \
          REF="${HEAD_VAL#ref:}"; \
          if [ -f ".git/${REF}" ]; then \
            COMMIT="$(tr -d ' \r\n' < ".git/${REF}")"; \
          elif [ -f .git/packed-refs ]; then \
            COMMIT="$(awk -v r="${REF}" '$2 == r { print $1; exit }' .git/packed-refs)"; \
          fi ;; \
        *) COMMIT="${HEAD_VAL}" ;; \
      esac; \
    fi; \
    BUILD_TIME="${PARCELOT_BUILD_TIME:-}"; \
    if [ -z "${BUILD_TIME}" ]; then \
      BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
    fi; \
    LDFLAGS="-s -w -X github.com/dvorinka/parcelot/internal/buildinfo.Version=${VERSION} -X github.com/dvorinka/parcelot/internal/buildinfo.Commit=${COMMIT} -X github.com/dvorinka/parcelot/internal/buildinfo.BuildTime=${BUILD_TIME}"; \
    CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/parcelot-scan-worker ./cmd/parcelot-scan-worker && \
    CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/parcelot-sandbox ./cmd/parcelot-sandbox

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata bubblewrap && \
    adduser -D -u 10001 parcelot && \
    mkdir -p /var/lib/parcelot/work && chown -R parcelot:parcelot /var/lib/parcelot
USER parcelot
COPY --from=builder --chmod=0755 /out/parcelot-scan-worker /usr/local/bin/parcelot-scan-worker
COPY --from=builder --chmod=0755 /out/parcelot-sandbox /usr/local/bin/parcelot-sandbox
ENV PARCELOT_SCAN_WORKER_SANDBOX=/usr/local/bin/parcelot-sandbox \
    PARCELOT_SCAN_WORKER_WORK_DIR=/var/lib/parcelot/work
ENTRYPOINT ["/usr/local/bin/parcelot-scan-worker"]
