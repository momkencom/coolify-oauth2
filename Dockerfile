# Build the gateway as a static Go binary.
FROM golang:1.27-alpine AS build
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY . .
# go.sum is generated and verified from the checked-in module graph.
# This keeps Docker builds reproducible even if a contributor omitted go.sum.
RUN go mod tidy && go mod verify
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/coolify-oauth2 ./cmd/gateway

# Minimal runtime with CA roots for the HTTPS Coolify upstream.
FROM alpine:3.22
RUN apk add --no-cache ca-certificates wget \
    && addgroup -S -g 10001 gateway \
    && adduser -S -D -H -u 10001 -G gateway gateway \
    && mkdir -p /var/lib/coolify-oauth2 \
    && chown -R gateway:gateway /var/lib/coolify-oauth2
COPY --from=build --chown=10001:10001 /out/coolify-oauth2 /usr/local/bin/coolify-oauth2
ENV GATEWAY_HTTP_ADDR=:8080 \
    GATEWAY_DATABASE_PATH=/var/lib/coolify-oauth2/gateway.db
USER 10001:10001
EXPOSE 8080
VOLUME ["/var/lib/coolify-oauth2"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/coolify-oauth2"]
