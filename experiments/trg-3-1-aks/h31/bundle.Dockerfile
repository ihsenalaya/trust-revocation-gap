ARG REGISTRY
FROM ${REGISTRY}/trg/p5-driver@sha256:969fc51cc45d551b306b746c9467f7fc233a360441f9535c0389b81a36e5646c AS render
USER 0
WORKDIR /work
COPY first/objects.yaml first/objects.yaml
COPY plans/build.py h31/arm.py h31/plan.py /p5/
COPY h31/package.py h31/package.py
RUN python3 -I -B h31/package.py
FROM scratch
COPY --from=render /release/ /
