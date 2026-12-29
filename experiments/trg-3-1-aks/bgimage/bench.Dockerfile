# SPDX-License-Identifier: Apache-2.0
# linux/amd64, Docker Hub library/python:3.11-slim-bookworm
FROM docker.io/library/python:3.11-slim-bookworm@sha256:868a6a1e674d0095a1d8b8c1521a647d7fe811ce10f30a25cad6ab056e921411 AS python
RUN test "$(dpkg --print-architecture)" = amd64 && ln -s /usr/local/bin/python3 /usr/bin/python3

FROM python AS build
WORKDIR /recipe
COPY fetch.py inputs.sha256 bench_test.py ./
RUN sha256sum fetch.py inputs.sha256 bench_test.py && \
    /usr/bin/python3 -I -B -S fetch.py bench /opt/bg && \
    chmod 0755 /opt/bg /opt/bg/traffic && chmod 0444 /opt/bg/traffic/*.py
USER 65532:65532
RUN /usr/bin/python3 -I -B -S bench_test.py -v

FROM python AS bench
COPY --from=build /opt/bg/traffic/ /opt/bg/traffic/
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3","-I","-B","-S","/opt/bg/traffic/serve.py"]
