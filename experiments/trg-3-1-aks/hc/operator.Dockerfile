# SPDX-License-Identifier: Apache-2.0
# ACR only, audited P5 telemetry and the Azure TRG 3.1 multi-artifact scheduler
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
WORKDIR /parent
COPY p5q/fetch.py /extension/fetch.py
RUN set -eu; \
    test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = linux/amd64; \
    test "$(go env GOVERSION)" = go1.27.5; \
    python3 -I -B -S /extension/fetch.py "$TRG_GIT_SHA"
COPY multitrust /multi
COPY hc/extend.py /extension/extend.py
WORKDIR /parent/operator
RUN set -eu; \
    sha256sum --strict --quiet -c ../operator-inputs.sha256; \
    python3 -I -B /extension/extend.py; \
    go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^TestHCRank' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /trg-p5 ./cmd; \
    go mod verify; \
    sha256sum /trg-p5 | cut -d' ' -f1 > /operator.sha256; \
    sha256sum /trg-p5 ../operator-inputs.sha256 internal/controller/multi*.go internal/fleet/*.go
FROM scratch
COPY --from=build /trg-p5 /operator.sha256 /
