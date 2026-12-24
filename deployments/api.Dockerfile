FROM node:24-alpine AS web
WORKDIR /build/apps/web
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
COPY apps/web/package.json apps/web/pnpm-lock.yaml ./
RUN npm install -g pnpm@12.21.0 && pnpm install --frozen-lockfile
COPY apps/web ./
COPY openapi.yaml ../../openapi.yaml
COPY README.md ../../README.md
COPY docs ../../docs
ARG VITE_SENTRY_DSN=
ENV VITE_SENTRY_DSN=${VITE_SENTRY_DSN}
RUN pnpm generate && pnpm build

FROM golang:1.27-alpine AS backend
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /build/apps/web/dist ./apps/web/dist
ARG PARCELOT_VERSION=
ARG PARCELOT_COMMIT=
ARG PARCELOT_BUILD_TIME=
ARG HEXU_VERSION=2.0.0
ARG HEXU_COMMIT=
ARG HEXU_BUILD_TIME=
RUN set -eu; \
    VERSION="${PARCELOT_VERSION:-${HEXU_VERSION:-2.0.0}}"; \
    COMMIT="${PARCELOT_COMMIT:-${HEXU_COMMIT:-}}"; \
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
    BUILD_TIME="${PARCELOT_BUILD_TIME:-${HEXU_BUILD_TIME:-}}"; \
    if [ -z "${BUILD_TIME}" ]; then \
      BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
    fi; \
    LDFLAGS="-s -w -X github.com/dvorinka/parcelot/internal/buildinfo.Version=${VERSION} -X github.com/dvorinka/parcelot/internal/buildinfo.Commit=${COMMIT} -X github.com/dvorinka/parcelot/internal/buildinfo.BuildTime=${BUILD_TIME}"; \
    CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/hexu-api ./cmd/hexu-api && \
    CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/hexu ./cmd/hexu

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 hexu && mkdir -p /var/lib/hexu/artifacts && chown -R hexu:hexu /var/lib/hexu
USER hexu
COPY --from=backend /out/hexu-api /usr/local/bin/hexu-api
COPY --from=backend /out/hexu /usr/local/bin/hexu
COPY --from=backend /src/apps/web/dist /var/lib/hexu/web
ENV PARCELOT_WEB_DIR=/var/lib/hexu/web
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/hexu-api"]
