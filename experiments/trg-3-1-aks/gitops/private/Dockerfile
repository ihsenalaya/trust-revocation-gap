# Context: experiments/trg-3-1-aks/gitops/private (Linux amd64).
# No credential, cluster, Azure API, package manager or external fixtures.
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
WORKDIR /work
COPY audit.py manifest.py replay.py test_private.py ./
USER 10001:10001
RUN ["python3","-I","-B","-S","test_private.py","-v"]
