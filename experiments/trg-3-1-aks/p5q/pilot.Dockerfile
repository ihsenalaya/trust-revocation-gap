ARG REGISTRY
FROM ${REGISTRY}/trg/p5-driver@sha256:969fc51cc45d551b306b746c9467f7fc233a360441f9535c0389b81a36e5646c
USER 0
COPY p5q/run.py first/spool/dual.py /p5/
RUN python3 -I -B -c 'from pathlib import Path; p=Path("/p5/dual.py"); s=p.read_text(); assert s.count("q1/")==1; p.write_text(s.replace("q1/","p5q/"))'
USER 10001:10001
RUN python3 -I -B -c 'from pathlib import Path; import hashlib,json;print("P5Q_SOURCES",json.dumps({k:hashlib.sha256((Path("/p5")/k).read_bytes()).hexdigest() for k in ("run.py","images.py","arm.py","dual.py")},sort_keys=True))'
RUN python3 -I -B /p5/preflight.py && python3 -I -B -c "import runpy;runpy.run_path('/p5/run.py',run_name='preflight');print('P5_RUNTIME 2.1 imported')"
