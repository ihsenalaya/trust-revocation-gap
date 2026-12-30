ARG REGISTRY
FROM ${REGISTRY}/trg/d88-p3fix@sha256:5509a37fa3b1134e1501e0408f815bcb0a3f02df837eeba968fbbedebe2aec37
USER 0
COPY direct88/p3/audit.py /p5/preaudit.py
COPY direct88/p3v2/transition.py /p5/transition.py
RUN python3 -I -B /p5/transition.py
USER 10001:10001
RUN python3 -I -B /p5/wave.py --check && python3 -I -B /p5/test_lease.py
