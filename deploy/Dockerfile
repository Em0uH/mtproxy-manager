FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mtproxy-mgr ./cmd/mtproxy-mgr

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /out/mtproxy-mgr /usr/local/bin/mtproxy-mgr
VOLUME ["/data"]
EXPOSE 8088
ENTRYPOINT ["/usr/local/bin/mtproxy-mgr", "--data", "/data", "--listen", "0.0.0.0:8088"]
