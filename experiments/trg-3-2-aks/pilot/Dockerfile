# Flat context: this file and the three pinned verifier modules from 3.1.
ARG REGISTRY
FROM ${REGISTRY}/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
USER 0:0
COPY evidence.py probe.py observer.py /opt/trg31/
RUN cd /opt/trg31 && chmod 0444 evidence.py probe.py observer.py && python3 -I -B -S -c "import hashlib,sys,ssl,http.client,pathlib,socket; check={'evidence.py':'4c9e42223888cc181bf7da68313a953eac26c8dffe416bac009af111e1ddb7bf','probe.py':'dc16b986378164cb33080a24e90dde45dc6aae34f0bf7f2c9dc799ef7d69f616','observer.py':'b5be985b1c0f7b6a085fef4358ff76ba7afd2b5549c3fe0547256edb77e55806'}; assert all(hashlib.sha256(pathlib.Path(k).read_bytes()).hexdigest()==v for k,v in check.items());sys.path.insert(0,'.');import evidence,probe,observer; print(sys.version)"
USER 10001:10001
ENTRYPOINT ["python3","-I","-B","-S","/opt/trg31/probe.py"]
CMD []
