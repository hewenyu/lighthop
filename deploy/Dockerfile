FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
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
RUN target_os="${TARGETOS:-linux}"; \
    target_arch="${TARGETARCH:-amd64}"; \
    test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = "${target_os}/${target_arch}"
RUN ver="0.1.0"; \
    case "${VERSION}" in v[0-9]*) ver="${VERSION#v}" ;; [0-9]*) ver="${VERSION}" ;; esac; \
    target_os="${TARGETOS:-linux}"; \
    target_arch="${TARGETARCH:-amd64}"; \
    ldflags="-s -w -buildid= -X main.Version=${ver} -X github.com/hewenyu/lighthop/internal/server.Version=${ver} -X github.com/hewenyu/lighthop/internal/relay.Version=${ver}"; \
    mkdir -p /out/bin && \
    CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/bin/lighthop-server ./cmd/lighthop-server && \
    CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/bin/lighthop-relay ./cmd/lighthop-relay && \
    CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/bin/lighthop-entrypoint ./deploy/entrypoint && \
    install -d -m 0700 /out/var/lib/lighthop && \
    install -d -m 0755 /out/etc/lighthop
RUN LIGHTHOP_SERVER_BIN=/out/bin/lighthop-server LIGHTHOP_RELAY_BIN=/out/bin/lighthop-relay /out/bin/lighthop-entrypoint --version && \
    LIGHTHOP_SERVER_BIN=/out/bin/lighthop-server /out/bin/lighthop-entrypoint server --version && \
    LIGHTHOP_RELAY_BIN=/out/bin/lighthop-relay /out/bin/lighthop-entrypoint relay --version && \
    LIGHTHOP_SERVER_BIN=/out/bin/lighthop-server /out/bin/lighthop-entrypoint server --validate-config && \
    LIGHTHOP_RELAY_BIN=/out/bin/lighthop-relay /out/bin/lighthop-entrypoint relay --validate-config

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/bin/lighthop-entrypoint /usr/local/bin/lighthop-entrypoint
COPY --from=build /out/bin/lighthop-server /usr/local/bin/lighthop-server
COPY --from=build /out/bin/lighthop-relay /usr/local/bin/lighthop-relay
COPY --from=build --chown=65532:65532 /out/var/lib /var/lib
COPY --from=build --chown=0:0 /out/etc /etc
COPY --from=build /src/LICENSE /usr/share/doc/lighthop/LICENSE
USER 65532:65532
WORKDIR /var/lib/lighthop
EXPOSE 8443/tcp 9443/tcp 9444/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/lighthop-entrypoint"]
