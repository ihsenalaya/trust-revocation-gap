FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS roots
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=roots /etc/ssl/certs/ca-certificates.crt /etc/debian-bundle.crt
ENV SSL_CERT_FILE=/etc/debian-bundle.crt
WORKDIR /work
COPY networkpath/ networkpath/
COPY qualification/ qualification/
COPY metering/ metering/
COPY evidence/ evidence/
RUN python3 -I -B -S metering/window.py
COPY terraform/ terraform/
COPY infra/check-public.py infra/
RUN python3 -I -B -S networkpath/test_path.py
RUN python3 -I -B -S infra/check-public.py
