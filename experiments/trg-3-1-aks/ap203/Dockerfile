FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545 AS bundle
WORKDIR /work
COPY first first
COPY ap203 ap203
COPY ap202/check_offsets.py ap202/check_offsets.py
COPY runs/ap202-20261230 runs/ap202-20261230
RUN python3 -I -S -B ap202/check_offsets.py && python3 -I -B ap203/test_offset.py
RUN python3 -I -S -B ap203/package.py && python3 -I -S -B ap203/contracts.py && python3 -I -S -B ap203/test_decisions.py
FROM scratch
COPY --from=bundle /release/ /
