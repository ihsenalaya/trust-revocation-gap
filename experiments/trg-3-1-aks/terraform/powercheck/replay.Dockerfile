FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
WORKDIR /work
COPY terraform/powercheck/ terraform/powercheck/
COPY evidence/aks-create.json evidence/aks-ready.json evidence/aks-stop.json evidence/
USER 10001:10001
RUN python3 -I -B -S terraform/powercheck/replay.py && python3 -I -B -S terraform/powercheck/test_power.py -v
