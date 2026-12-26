FROM golang:1.25.5-bookworm@sha256:d9132cce84391efab786495288756d60e1da215b1f94e87860aeefc3d4c45b6d AS build
WORKDIR /src
ENV GOTOOLCHAIN=local GOMAXPROCS=4 GOFLAGS="-p=4" CGO_ENABLED=1
COPY . .
ARG TAGS=netgo,osusergo,sqlite_omit_load_extension
RUN --mount=type=cache,id=rd-api125mods,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=rd-api125compile,target=/root/.cache/go-build,sharing=locked \
    go test -tags "$TAGS" -mod=readonly -count=1 -json ./service ./http/controller/api ./utils ./lib/lock ./lib/jwt >/checks.jsonl || \
    (grep -E '"Action":"fail"|ios_.*[.]go:[0-9]+: |pilot_audit_test.go:|panic:|"Action":"build-fail"|unsupported Scan' /checks.jsonl | head -20; exit 1)
RUN --mount=type=cache,id=rd-api125mods,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=rd-api125compile,target=/root/.cache/go-build,sharing=locked \
    go build -trimpath -tags "$TAGS" -mod=readonly -ldflags '-s -w -linkmode external -extldflags -static' -o /apimain ./cmd && \
    readelf -h /apimain | grep AArch64 && ! readelf -l /apimain | grep INTERP && \
    ! readelf -d /apimain | grep NEEDED && /apimain --help >/dev/null && sha256sum /apimain
FROM scratch
COPY --from=build /apimain /checks.jsonl /
