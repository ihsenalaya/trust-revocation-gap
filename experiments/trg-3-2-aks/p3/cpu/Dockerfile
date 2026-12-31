ARG REGISTRY
FROM ${REGISTRY}/trg/d32-p3r@sha256:c10bcd819692d78fa0a85b1d1648219ec659f0298355e4db551d4050fbb6591f
USER 0
COPY mount_cpu.py /p5/mount_cpu.py
RUN python3 -I -B /p5/mount_cpu.py && sha256sum /p5/mount_cpu.py /p5/wave.py /p5/dual.py /trg-p3
USER 10001:10001
RUN python3 -I -B /p5/wave.py --check && python3 -I -B /p5/test_lease.py
