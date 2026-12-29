# SPDX-License-Identifier: Apache-2.0
# linux/amd64, Docker Hub library/golang:1.27.5-bookworm
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB
WORKDIR /parent
COPY build.sh fetch.py /extension/
RUN python3 -I -B -S /extension/fetch.py "$TRG_GIT_SHA"
COPY overlay.py inventory.py test-acr.sh /extension/
COPY controller/ /extension/controller/
COPY admission/ /extension/admission/
COPY fleet/ /extension/fleet/
WORKDIR /extension
RUN bash /extension/test-acr.sh

FROM scratch AS receipts
COPY --from=build /out/receipts/ /receipts/

FROM scratch AS admission
COPY --from=build /out/trg-admission /trg-admission
USER 10001:10001
ENTRYPOINT ["/trg-admission"]

FROM scratch AS controller
COPY --from=build /out/trg-controller /trg-controller
USER 10001:10001
ENTRYPOINT ["/trg-controller"]
