# SPDX-License-Identifier: Apache-2.0
# ACR Tasks, Linux amd64. Context experiments/trg-3-1-aks, file p5q/operator.Dockerfile.
# Native P5 scheduler. Single namespace, no added request limiter or enforcement.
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
COPY p5q/context.py /extension/context.py
RUN python3 -I -B -S /extension/context.py
WORKDIR /parent/operator
RUN set -eu; \
    sha256sum --strict --quiet -c ../operator-inputs.sha256; \
    go test -mod=readonly -buildvcs=false -trimpath -count=1 -v ./internal/trgtrace; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w" -o /trg-p5 ./cmd; \
    go mod verify; \
    sha256sum --strict --quiet -c ../operator-inputs.sha256; \
    sha256sum /trg-p5 ../operator-inputs.sha256 cmd/main.go \
      internal/controller/artifacttrustassessment_controller.go \
      internal/collector/controlledevidence.go internal/trgtrace/trace.go
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=build /trg-p5 /trg-p5
COPY --from=build /p5 /p5
RUN python3 -I -B -c "import sys, platform, importlib.util; print('P5_RUNTIME', platform.python_version(), platform.machine(), 'crypto',bool(importlib.util.find_spec('cryptography')), 'pip',bool(importlib.util.find_spec('pip')))"
USER 10001:10001
