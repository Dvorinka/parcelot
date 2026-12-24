FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/parcelot ./cmd/parcelot

FROM alpine:3.23
RUN apk add --no-cache ca-certificates git \
    && adduser -D -u 10001 parcelot
USER parcelot
WORKDIR /workspace
COPY --from=builder /out/parcelot /usr/local/bin/parcelot
ENTRYPOINT ["/usr/local/bin/parcelot"]
CMD ["help"]
