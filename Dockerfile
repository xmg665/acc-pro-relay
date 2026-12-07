FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/acc-pro-relay ./cmd/relay

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
ENV TZ=Asia/Shanghai
WORKDIR /app
COPY --from=builder /out/acc-pro-relay /usr/local/bin/acc-pro-relay
VOLUME ["/data"]
ENV RELAY_DB_PATH=/data/relay.db \
    RELAY_ADMIN_ADDR=:19090 \
    RELAY_HTTP_ADDR=:80 \
    RELAY_HTTPS_ADDR=:443
EXPOSE 19090 80 443
ENTRYPOINT ["/usr/local/bin/acc-pro-relay"]
