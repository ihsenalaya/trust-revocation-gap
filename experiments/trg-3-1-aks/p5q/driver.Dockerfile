# Inputs are the two checked Azure outputs in receipts.json, supplied by ARM.
ARG REGISTRY
FROM ${REGISTRY}/trg/p5-images@sha256:ac0c7f3c9f7943650670a81ac0a8b5a3d87c3d8c7a5e71c58a3a5e08d59afbab AS workloads
FROM ${REGISTRY}/trg/p5-operator@sha256:18c7737aa3ddbb43ef2f1410f984469d2a0765991ba48ae702f205b9013eb910 AS pilot
USER 0
COPY p5q/wheels.txt /p5/wheels.txt
RUN python3 -I -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --require-hashes --target=/p5 -r /p5/wheels.txt
COPY p5q/images.py p5q/arm.py p5q/preflight.py /p5/
COPY --from=workloads /release /payload
USER 10001:10001
RUN python3 -B -I /p5/preflight.py
