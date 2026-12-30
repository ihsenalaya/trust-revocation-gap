# Static Linux validation. Context is experiments/trg-3-1-aks, no cloud or cluster credentials.
FROM docker.io/library/node:22-bookworm-slim@sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6 AS node
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65
COPY --from=node /usr/local/bin/node /usr/local/bin/node
WORKDIR /work
COPY kyverno/policies.cjs kyverno/
COPY gitops/render.py gitops/window.py gitops/test_render.py gitops/
COPY gitops/bridge/guard.py gitops/bridge/verify.cjs gitops/bridge/test_bridge.py gitops/bridge/fixture.cjs gitops/bridge/
COPY terraform/powercheck/ terraform/powercheck/
RUN cd terraform/powercheck && python3 -I -B -S release.py
RUN python3 -I -B -S gitops/bridge/test_bridge.py -v
