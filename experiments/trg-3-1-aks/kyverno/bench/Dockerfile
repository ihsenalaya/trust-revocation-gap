FROM docker.io/library/registry:3.0.0@sha256:5b12b22f21522fe69443079df04c0f3f42cb9977857f3c20404386652a6c6d8e AS registry
FROM docker.io/library/node:22-bookworm-slim@sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6 AS node
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65
COPY --from=registry /bin/registry /opt/registry
COPY --from=node /usr/local/bin/node /usr/local/bin/node
WORKDIR /work
COPY kyverno/policies.cjs kyverno/
COPY kyverno/bench/ kyverno/bench/
RUN python3 -I -B -S kyverno/bench/tools.py
RUN python3 -I -B -S kyverno/bench/check.py
