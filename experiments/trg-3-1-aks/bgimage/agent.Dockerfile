# SPDX-License-Identifier: Apache-2.0
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local \
    GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB CGO_ENABLED=0
WORKDIR /recipe
COPY fetch.py inputs.sha256 ./
COPY toolchain.sh ./
RUN python3 -I -B -S fetch.py agent /parent && bash toolchain.sh
COPY agent.sh mirror.go mirror_test.go ./
RUN bash agent.sh

FROM scratch AS agent
COPY --from=build /out/trg-agent /trg-agent
COPY --from=build /out/trg31.o /trg31.o
COPY --from=build /out/trg31r.o /trg31r.o
USER 10001:10001
ENTRYPOINT ["/trg-agent"]
