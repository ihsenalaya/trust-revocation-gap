# SPDX-License-Identifier: Apache-2.0
# Context experiments/trg-3-1-aks. No credentials. No cluster operations.
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB CGO_ENABLED=0
WORKDIR /parent
COPY multitrust/build.sh multitrust/fetch.py /extension/
# Use the parent's lecture/SHA256SUMS pin for the A-only patch, replacing
# the B/C patch in the fetcher's private allowlist. No local repository needed.
RUN set -eux; \
    sed -i 's|^0d8cd98bfd1cee1d2f9ff5e18053311ed060053d3afd35f3001a8ae4f4f421a5  controller/integration.patch$|c87f7a7b344cf8012fc26d3be1df9198587292927dec963af6be02edbeb16f56  controller/observation.patch|' /extension/build.sh; \
    grep -Fxq 'c87f7a7b344cf8012fc26d3be1df9198587292927dec963af6be02edbeb16f56  controller/observation.patch' /extension/build.sh; \
    python3 -I -B -S /extension/fetch.py "$TRG_GIT_SHA"
WORKDIR /parent/operator
RUN set -eux; src=../experiments/trg-3-1-ebpf-enforcement/lecture/controller; \
    test ! -f "$src/integration.patch"; \
    sha256sum --quiet -c "$src/base.sha256"; \
    git apply --check "$src/observation.patch"; \
    git apply "$src/observation.patch"; \
    cp "$src/trace31.go" internal/controller/; \
    go build -mod=readonly -trimpath -ldflags="-s -w" -buildvcs=false -o /trg-a ./cmd; \
    sha256sum /trg-a "$src/observation.patch" internal/controller/trace31.go cmd/main.go internal/controller/artifacttrustassessment_controller.go
COPY ap203/source.go cmd/ap203/main.go
RUN set -eux; src=../experiments/trg-3-1-ebpf-enforcement/lecture/admission/source.go; \
    sed -n '/^type statement struct/,/^func must(/{ /^func must(/!p; }; /^func sign(/,/^}/p' "$src" >> cmd/ap203/main.go; \
    grep -Fq 'func sign(seed []byte,' cmd/ap203/main.go; \
    go build -mod=readonly -trimpath -ldflags="-s -w" -buildvcs=false -o /trg-source ./cmd/ap203; \
    sha256sum /trg-source cmd/ap203/main.go
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=build /trg-a /trg-a
COPY --from=build /trg-source /trg-source
USER 10001:10001
