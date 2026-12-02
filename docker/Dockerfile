FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY core ./core
COPY web ./web
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/lanroom-hub ./core/cmd/lanroom-hub

FROM alpine:3.20
RUN apk add --no-cache tzdata
WORKDIR /app
COPY --from=builder /out/lanroom-hub /usr/local/bin/lanroom-hub
VOLUME ["/data"]
EXPOSE 8080 5353/udp
ENTRYPOINT ["lanroom-hub", "--headless", "--data-dir", "/data"]
