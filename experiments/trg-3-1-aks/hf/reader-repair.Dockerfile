ARG REGISTRY
FROM ${REGISTRY}/trg/p5-driver@sha256:969fc51cc45d551b306b746c9467f7fc233a360441f9535c0389b81a36e5646c AS render
USER 0
WORKDIR /work
COPY first/objects.yaml first/objects.yaml
COPY plans/build.py hc/arm.py hc/plan.py /p5/
COPY hc/package.py hc/package.py
RUN python3 -I -B -c 'from pathlib import Path; p=Path("hc/package.py"); s=p.read_text(); assert s.count("name = \"hc-\" + batch")==1 and s.count("attempts=[\"hc\"")==1; p.write_text(s.replace("name = \"hc-\" + batch", "name = \"hf2-\" + batch").replace("attempts=[\"hc\"", "attempts=[\"hf\""))'
ARG HC_FIRST
ARG HC_LAST
ARG HC_PREVIOUS_SHA256
RUN python3 -I -B hc/package.py --first "$HC_FIRST" --last "$HC_LAST" --previous-sha256 "$HC_PREVIOUS_SHA256"
FROM scratch
COPY --from=render /release/ /
