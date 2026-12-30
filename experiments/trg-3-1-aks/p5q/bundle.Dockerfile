ARG REGISTRY
FROM ${REGISTRY}/trg/p5-driver@sha256:969fc51cc45d551b306b746c9467f7fc233a360441f9535c0389b81a36e5646c AS render
USER 0
WORKDIR /work
COPY first/objects.yaml first/objects.yaml
COPY p5q/package.py p5q/package.py
RUN python3 -I -B p5q/package.py
FROM scratch
COPY --from=render /release/ /
