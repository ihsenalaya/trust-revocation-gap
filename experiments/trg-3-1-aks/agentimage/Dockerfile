# SPDX-License-Identifier: Apache-2.0
# linux/amd64, Docker Hub library/golang:1.27.5-bookworm
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local \
    GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1450MiB CGO_ENABLED=0 \
    CLANG=/tools/usr/lib/llvm-15/bin/clang
WORKDIR /recipe
COPY agent.sha256 prepare.sh ./
RUN bash prepare.sh
COPY collect.go collect_test.go check.sh ./
RUN bash check.sh

FROM scratch AS collector
COPY --from=build /out/trg-collect /trg-collect
USER 10001:10001
ENTRYPOINT ["/trg-collect"]

FROM scratch AS agent
COPY --from=build /out/trg-agent /trg-agent
COPY --from=build /out/trg31.o /trg31.o
COPY --from=build /out/trg-collect /trg-collect
USER 10001:10001
ENTRYPOINT ["/trg-agent"]
