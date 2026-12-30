# SPDX-License-Identifier: Apache-2.0
# Ephemeral helper for p5q/transport.yaml only. This image is never pushed.
ARG REGISTRY
FROM ${REGISTRY}/trg/p5-images@sha256:ac0c7f3c9f7943650670a81ac0a8b5a3d87c3d8c7a5e71c58a3a5e08d59afbab AS payload
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS cli
ENV GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
WORKDIR /tool
RUN set -eu; \
    test "$(go env GOVERSION)" = go1.27.5; \
    go install -trimpath oras.land/oras/cmd/oras@v1.5.0; \
    go version -m /go/bin/oras | grep -E '^[[:space:]]+mod[[:space:]]+oras\.land/oras[[:space:]]+v1\.5\.0[[:space:]]+h1:'; \
    sha256sum /go/bin/oras
# Only a name check, never run the PowerShell script or copy it to the final stage.
COPY infra/control.ps1 p5q/transport.py /tool/
ARG REGISTRY
RUN python3 -I -B -S /tool/transport.py pin-source

FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=cli /etc/ssl/certs/ca-certificates.crt /etc/debian-bundle.crt
COPY --from=cli /go/bin/oras /usr/local/bin/oras
COPY --from=cli /tool/host.sha256 /opt/p5/host.sha256
COPY --from=payload /release/ /release/
COPY p5q/images.py p5q/transport.py p5q/receipts.json /opt/p5/
RUN python3 -I -B -S /opt/p5/images.py verify /release
ENTRYPOINT ["python3", "-I", "-B", "-S", "/opt/p5/transport.py"]
