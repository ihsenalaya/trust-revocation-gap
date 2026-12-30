ARG REGISTRY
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
COPY adaptive88/multitrust.sha256 /extension/multitrust.sha256
RUN cd /multi && sha256sum --strict --quiet -c /extension/multitrust.sha256
COPY hc/extend.py /extension/extend.py
WORKDIR /parent/operator
RUN set -eu; \
    sha256sum --strict --quiet -c ../operator-inputs.sha256; \
    python3 -I -B /extension/extend.py; \
    go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^TestHCRank' ./internal/controller;
COPY direct88/p14fix/order.patch /extension/order.patch
COPY direct88/p14fix/barrier.go direct88/p14fix/barrier_test.go internal/controller/
RUN set -eu; \
    echo "2375c1859e3ddd5a1401dd816d4e05aa3c3d9f715cb43abde0da7eecd4b0307b  internal/controller/trg31_effects.go" | sha256sum -c -; \
    git apply --check /extension/order.patch; git apply /extension/order.patch; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^TestP14Fence$' ./internal/controller; \
    echo "RS barrier verified"
COPY controller32 /controller32
COPY admission cmd/trg32
COPY seed32.go prepare32.py /extension/
RUN set -eu; \
    python3 -I -B /extension/prepare32.py; \
    gofmt -w internal/controller/state32.go internal/controller/trg31.go internal/controller/trg31_effects.go internal/fence32/*.go; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -run '^Test(TRG32|P14Fence$)' ./internal/controller ./internal/fence32 ./cmd/trg32; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /trg-p5 ./cmd; \
    go mod verify; \
    sha256sum /trg-p5 | cut -d' ' -f1 > /operator.sha256; \
    sha256sum /trg-p5 /extension/order.patch internal/controller/barrier.go internal/controller/trg31_effects.go
FROM ${REGISTRY}/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
COPY --from=build /trg-p5 /trg-p5
COPY --from=build /operator.sha256 /p5/operator.sha256
RUN python3 -I -B -c "import hashlib,pathlib; assert hashlib.sha256(pathlib.Path('/trg-p5').read_bytes()).hexdigest()==pathlib.Path('/p5/operator.sha256').read_text().strip()"
