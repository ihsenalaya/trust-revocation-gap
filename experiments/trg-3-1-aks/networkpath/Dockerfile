# Context restricted to networkpath/. Tests are synthetic and require no Azure credentials.
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545 AS tests
WORKDIR /work
COPY probe.py verify.py test_path.py ./
RUN python3 -I -B -S test_path.py -v

FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
COPY --from=tests /work/probe.py /probe.py
USER 65532:65532
ENTRYPOINT ["python3","-I","-B","-S","/probe.py"]
