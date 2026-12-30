# Azure ACR Tasks, context experiments/trg-3-1-aks. No Kubernetes material at build.
ARG REGISTRY
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
WORKDIR /parent
COPY p5q/fetch.py /extension/fetch.py
RUN python3 -I -B -S /extension/fetch.py "$TRG_GIT_SHA"
COPY multitrust /multi
COPY hc/extend.py /extension/hc.py
COPY direct88/p3/extend.py /extension/extend.py
COPY direct88/p3fix/adapt.py direct88/p3fix/renew.go direct88/p3fix/renew_test.go /extension/
WORKDIR /parent/operator
RUN set -eu; sha256sum --strict --quiet -c ../operator-inputs.sha256; \
    python3 -I -B /extension/adapt.py; \
    go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^TestP3Fix' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /trg-p3 ./cmd; \
    go mod verify; sha256sum /trg-p3 | cut -d' ' -f1 > /operator.sha256; \
    sha256sum /trg-p3 ../operator-inputs.sha256 internal/controller/trg31*.go internal/fleet/*.go
FROM ${REGISTRY}/trg/d88-p3@sha256:e4574452aa302853e2cd34c8814f98cce1b486489eb19a43f339ca6bdad9836b
USER 0
COPY --from=build /trg-p3 /trg-p3
COPY --from=build /operator.sha256 /p5/p3.sha256
COPY direct88/p3fix/mount.py direct88/p3fix/lease.py direct88/p3fix/test_lease.py /p5/
RUN python3 -I -B /p5/mount.py
USER 10001:10001
RUN python3 -I -B /p5/wave.py --check && python3 -I -B /p5/test_lease.py
