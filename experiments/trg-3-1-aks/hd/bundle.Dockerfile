# SPDX-License-Identifier: Apache-2.0
# ACR build context experiments/trg-3-1-aks. No acquisition and no live inputs.
ARG REGISTRY
FROM ${REGISTRY}/trg/hc-pilot@sha256:5650c38a9c430087c26d1368da3ead40f3f3f639a9808ae5293b25b20e88c408 AS render
USER 0
WORKDIR /work
COPY first/objects.yaml first/objects.yaml
COPY hc/package.py hc/images.json /work/hc/
COPY hd/package.py /work/hd/package.py
RUN python3 -I -B /work/hd/package.py
FROM scratch
COPY --from=render /release/ /
