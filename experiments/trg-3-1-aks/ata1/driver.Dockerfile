# SPDX-License-Identifier: Apache-2.0
# Context experiments/trg-3-1-aks. Linux amd64. No private inputs.
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB
WORKDIR /parent
COPY multitrust/build.sh multitrust/fetch.py /extension/
RUN python3 -I -B -S /extension/fetch.py "$TRG_GIT_SHA"
WORKDIR /parent/operator
COPY ata1/driver.go internal/controller/q1.go
RUN set -eux; src=../experiments/trg-3-1-ebpf-enforcement/lecture; \
    git apply "$src/controller/integration.patch"; \
    for name in trg31 trg31_effects metrics31 trace31; do cp "$src/controller/$name.go" internal/controller/; done; \
    sed -n '/^type statement struct/,/^func must(/{ /^func must(/!p; }; /^func sign(/,/^}/p; /^func sourceHandler(/,/^}/p' "$src/admission/source.go" >> internal/controller/q1.go; \
    sed -i 's/"trustgap-controlled-evidence"/"p2c-controlled-evidence"/g' internal/controller/artifacttrustassessment_controller.go; \
    grep -Fq 'ControlledEvidenceConfigMap = "p2c-controlled-evidence"' internal/controller/artifacttrustassessment_controller.go; \
    grep -Fq 'src.Data["phase"] == "p2c01"' internal/controller/q1.go; \
    grep -Fq '"/evidence/p2c01"' internal/controller/q1.go; \
    grep -Fq 'c.appraise(ctx, &f)' internal/controller/q1.go; \
    grep -Fq 'c.status(ctx, f, "pending")' internal/controller/q1.go; \
    grep -Fq 'c.Status().Update(ctx, a)' internal/controller/trg31.go; \
    mkdir cmd/q1; printf 'package main\nimport "github.com/ihsenalaya/trust-revocation-gap/operator/internal/controller"\nfunc main(){controller.RunQ1()}\n' > cmd/q1/main.go; \
    CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /trg-q1 ./cmd/q1; \
    sha256sum /trg-q1 internal/controller/trg31.go internal/controller/q1.go
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=build /trg-q1 /trg-q1
USER 10001:10001
