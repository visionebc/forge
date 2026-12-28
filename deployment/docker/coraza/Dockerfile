# FORGE validation-lab engine: Caddy + Coraza (OWASP Coraza WAF, SecLang).
FROM golang:1.26-alpine AS build
RUN apk add --no-cache git && go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
RUN xcaddy build --with github.com/corazawaf/coraza-caddy/v2 --output /caddy

FROM alpine:3.22
RUN apk add --no-cache curl ca-certificates
COPY --from=build /caddy /usr/bin/caddy
ENTRYPOINT ["/usr/bin/caddy"]
