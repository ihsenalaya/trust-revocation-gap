ARG REGISTRY
FROM ${REGISTRY}/trg/d32-probes@sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b
USER 0:0
COPY exercise trg31.o probes.py /
RUN chmod 0555 /exercise && chmod 0444 /probes.py /trg31.o
USER 10001:10001
