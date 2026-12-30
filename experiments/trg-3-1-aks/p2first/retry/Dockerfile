FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545 AS bundle
WORKDIR /work
COPY first first
COPY p2first p2first
RUN python3 -I -S -B p2first/retry/package.py
FROM scratch
COPY --from=bundle /release/ /
