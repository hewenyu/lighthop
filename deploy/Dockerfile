FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY deploy/entrypoint ./deploy/entrypoint
COPY LICENSE ./LICENSE
ARG VERSION=0.1.0
ARG TARGETOS
ARG TARGETARCH
RUN test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = "${TARGETOS}/${TARGETARCH}"
RUN ver="0.1.0"; \
    case "${VERSION}" in v[0-9]*) ver="${VERSION#v}" ;; [0-9]*) ver="${VERSION}" ;; esac; \
    ldflags="-s -w -buildid= -X main.Version=${ver} -X github.com/hewenyu/lighthop/internal/server.Version=${ver} -X github.com/hewenyu/lighthop/internal/relay.Version=${ver}"; \
    mkdir -p /out/bin && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/bin/lighthop-server ./cmd/lighthop-server && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/bin/lighthop-relay ./cmd/lighthop-relay && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/bin/lighthop-entrypoint ./deploy/entrypoint && \
    install -d -m 0700 /out/var/lib/lighthop /out/run/lighthop && \
    install -d -m 0755 /out/etc/lighthop
RUN LIGHTHOP_SERVER_BIN=/out/bin/lighthop-server LIGHTHOP_RELAY_BIN=/out/bin/lighthop-relay /out/bin/lighthop-entrypoint --version && \
    LIGHTHOP_SERVER_BIN=/out/bin/lighthop-server /out/bin/lighthop-entrypoint server --version && \
    LIGHTHOP_RELAY_BIN=/out/bin/lighthop-relay /out/bin/lighthop-entrypoint relay --version && \
    LIGHTHOP_SERVER_BIN=/out/bin/lighthop-server /out/bin/lighthop-entrypoint server --validate-config && \
    LIGHTHOP_RELAY_BIN=/out/bin/lighthop-relay /out/bin/lighthop-entrypoint relay --validate-config

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/bin/lighthop-entrypoint /usr/local/bin/lighthop-entrypoint
COPY --from=build /out/bin/lighthop-server /usr/local/bin/lighthop-server
COPY --from=build /out/bin/lighthop-relay /usr/local/bin/lighthop-relay
COPY --from=build --chown=65532:65532 /out/var/lib /var/lib
COPY --from=build --chown=65532:65532 /out/run /run
COPY --from=build --chown=65532:65532 /out/etc /etc
COPY --from=build /src/LICENSE /usr/share/doc/lighthop/LICENSE
USER 65532:65532
WORKDIR /var/lib/lighthop
EXPOSE 8443/tcp 9443/tcp 9444/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/lighthop-entrypoint"]
