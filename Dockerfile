# Live checker API. Alpine ships OpenSSL 3.5+, which Probe B and the ML-DSA
# handshake need.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

FROM alpine:3.23
RUN apk add --no-cache openssl ca-certificates \
 && adduser -D -H -u 10001 app \
 && openssl list -tls-groups | grep -q X25519MLKEM768
USER app
COPY --from=build /out/api /usr/local/bin/api
ENV PORT=8080
EXPOSE 8080
CMD ["api"]
