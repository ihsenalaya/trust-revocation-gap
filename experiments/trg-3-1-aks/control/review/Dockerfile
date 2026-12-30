FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS roots
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=roots /etc/ssl/certs/ca-certificates.crt /etc/debian-bundle.crt
ENV SSL_CERT_FILE=/etc/debian-bundle.crt
WORKDIR /work
COPY control/ control/
COPY terraform/cluster/ terraform/cluster/
COPY metering/ metering/
COPY power/ power/
RUN python3 -I -B -S control/test_facts.py && python3 -I -B -S control/test_admit.py
RUN python3 -I -B -S control/review/test_release.py && python3 -I -B -S control/new/test_assemble.py
RUN python3 -I -B -S metering/test_reserve.py && python3 -I -B -S metering/test_reconcile.py
RUN python3 -I -B -S power/test_watch.py
