# SPDX-License-Identifier: Apache-2.0
FROM docker.io/library/python:3.11-slim-bookworm@sha256:868a6a1e674d0095a1d8b8c1521a647d7fe811ce10f30a25cad6ab056e921411 AS base
WORKDIR /audit
FROM base AS tests
COPY parent.py ./
RUN test "$(dpkg --print-architecture)" = amd64 && python3 -I -B -S parent.py
COPY continuity.py test_continuity.py ./
USER 65532:65532
RUN sha256sum /opt/parent/*.py ./*.py && python3 -I -B -S test_continuity.py -v

FROM base AS analysis
COPY --from=tests /opt/parent/verify.py /opt/parent/verify.py
COPY --from=tests /audit/continuity.py /audit/continuity.py
USER 65532:65532
ENTRYPOINT ["python3","-I","-B","-S","/audit/continuity.py"]
