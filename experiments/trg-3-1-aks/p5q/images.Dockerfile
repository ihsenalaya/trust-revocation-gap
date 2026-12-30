# SPDX-License-Identifier: Apache-2.0
# Context: experiments/trg-3-1-aks. No credentials. No workload execution.
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS roots
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545 AS prepare
COPY --from=roots /etc/ssl/certs/ca-certificates.crt /etc/debian-bundle.crt
ENV SSL_CERT_FILE=/etc/debian-bundle.crt TRG_P5_OCI_AZURE=1
COPY p5q/images.py /opt/trg/images.py
RUN python3 -I -S -B /opt/trg/images.py build /release
RUN python3 -I -S -B /opt/trg/images.py verify /release
# This scratch image transports an OCI directory. Its own digest is never a workload digest.
FROM scratch
COPY --from=prepare /release/ /release/
