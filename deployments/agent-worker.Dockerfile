# Hardened agent-worker image: parcelot-agent-worker only, rootless.
# The agent provider CLI (if any) is operator-supplied; no credentials are baked in.
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/parcelot-agent-worker ./cmd/parcelot-agent-worker

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata git && \
    adduser -D -u 10001 parcelot && \
    mkdir -p /var/lib/parcelot/work && chown -R parcelot:parcelot /var/lib/parcelot
USER parcelot
COPY --from=builder --chmod=0755 /out/parcelot-agent-worker /usr/local/bin/parcelot-agent-worker
ENV PARCELOT_AGENT_WORKER_WORK_DIR=/var/lib/parcelot/work PARCELOT_AGENT_WORKER_ALLOW_APPLY=false
ENTRYPOINT ["/usr/local/bin/parcelot-agent-worker"]
