# SPDX-License-Identifier: Apache-2.0
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local \
    GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB CGO_ENABLED=0
WORKDIR /recipe
COPY fetch.py inputs.sha256 ./
RUN python3 -I -B -S fetch.py control /parent
COPY overlay.py render_tests.py registry.go registry_test.go check.sh ./
RUN bash check.sh

FROM scratch AS gate
LABEL org.opencontainers.image.title="trg-bg-gate"
COPY --from=build /out/trg-bg-gate /trg-bg
USER 10001:10001
ENTRYPOINT ["/trg-bg"]
CMD ["gate"]

FROM scratch AS control
LABEL org.opencontainers.image.title="trg-bg-control"
COPY --from=build /out/trg-bg /trg-bg
USER 10001:10001
ENTRYPOINT ["/trg-bg"]
