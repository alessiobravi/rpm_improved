# syntax=docker/dockerfile:1.7
# rpm-lab-echo -- our own test upstream. Static binary on scratch: no OS, no
# packages, nothing to patch. Replaces traefik/whoami (1 CRITICAL, 25 HIGH).
ARG ALPINE_VERSION=3.24

FROM alpine:${ALPINE_VERSION} AS build
RUN apk update && apk upgrade --no-cache && apk add --no-cache go
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go build -ldflags="-s -w" -o /out/echo ./cmd/echo

FROM scratch AS runtime
COPY --from=build /out/echo /echo
LABEL org.opencontainers.image.title="rpm-lab-echo" \
      org.opencontainers.image.source="https://github.com/alessiobravi/rpm_improved" \
      org.opencontainers.image.licenses="MIT"
EXPOSE 80
ENTRYPOINT ["/echo"]
