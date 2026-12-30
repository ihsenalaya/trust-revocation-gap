# SPDX-License-Identifier: Apache-2.0
# ACR only. Context experiments/trg-3-1-aks. --no-push --no-cache
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65
WORKDIR /work
COPY bgimage/analysis/continuity.py bgimage/analysis/test_continuity.py bgimage/analysis/
COPY bgimage/flowcheck/check.py bgimage/flowcheck/
RUN install -d -o 65532 -g 65532 -m 0700 /opt/parent
USER 65532:65532
RUN python3 -I -B -S bgimage/flowcheck/check.py
