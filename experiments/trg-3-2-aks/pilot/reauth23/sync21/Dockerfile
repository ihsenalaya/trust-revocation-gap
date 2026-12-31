ARG REGISTRY
FROM ${REGISTRY}/trg/d32-probes@sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b
USER 0:0
COPY validate /opt/trg31/validate
COPY operations.py reader.py /opt/trg31/
RUN chmod 0555 /opt/trg31/validate && chmod 0444 /opt/trg31/operations.py /opt/trg31/reader.py && cd /opt/trg31 && python3 -IBS -c "import sys;sys.path.insert(0,'.');import operations; assert operations.TIMEOUT==180000000"
USER 10001:10001
