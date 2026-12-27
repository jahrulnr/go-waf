# The compiler runs on the machine that builds, also for another architecture:
# docker build --platform linux/arm64 . needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.23-alpine3.20 AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . /app

ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o go-waf cmd/main.go
RUN apk add --no-cache tzdata && mkdir -p /empty/cache /empty/data

# =================
FROM alpine:3.20 
WORKDIR /app

ENV PATH="$PATH:/app" \
    TZ=Asia/Jakarta

COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /empty/ /app/
COPY --from=builder /app/go-waf /app/go-waf
COPY config/devices /app/config/devices
COPY config/keywords.yml /app/config/keywords.yml
COPY views /app/views
COPY .env-example /app/.env-example

EXPOSE 8080
CMD [ "go-waf" ]