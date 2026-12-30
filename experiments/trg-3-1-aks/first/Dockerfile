FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
WORKDIR /work
COPY first/ /work/
USER 10001:10001
RUN python3 -I -B -S -c "import ast, pathlib, ssl, threading, secrets, http.server, gzip, queue; [ast.parse(x.read_bytes()) for x in pathlib.Path('.').rglob('*.py')]; print('Q1SSL',ssl.create_default_context().cert_store_stats())" && python3 -I -B -S spool/test_dual.py && python3 -I -B -S render.py
