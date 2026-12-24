# Builds audited jiwoochris/artex-global Go backend cleanly from source
# (never uses precompiled third-party binaries) and runs as non-root.
FROM golang:1.26-alpine AS builder
WORKDIR /src
ENV GOTOOLCHAIN=auto
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/artex ./cmd/artex

FROM alpine:3.21
RUN apk add --no-cache ca-certificates curl jq python3 bash \
    && addgroup -S artex && adduser -S -G artex artex \
    && mkdir -p /app/data /app/skills /tmp/artex-ws \
    && chown -R artex:artex /app /tmp/artex-ws

WORKDIR /app
COPY --from=builder /out/artex /app/artex
COPY --chown=artex:artex skills/ /app/skills/
RUN chmod 0755 /app/artex

USER artex
EXPOSE 8787 8788
ENTRYPOINT ["/app/artex"]
CMD ["-addr", ":8787", "-data", "/app/data", "-proxy", ""]
