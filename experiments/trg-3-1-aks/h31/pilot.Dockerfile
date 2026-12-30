ARG REGISTRY
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS roots
FROM ${REGISTRY}/trg/h31-operator@sha256:1ee9a1b40d06f31975e466871119788ab269e8b46fb20acc9d031bb301d637b7 AS operator
FROM ${REGISTRY}/trg/p5-driver@sha256:969fc51cc45d551b306b746c9467f7fc233a360441f9535c0389b81a36e5646c
USER 0
COPY --from=operator /trg-p5 /trg-p5
COPY --from=operator /operator.sha256 /p5/operator.sha256
COPY plans/build.py plans/import_sources.py h31/plan.py /p5/
COPY --from=roots /etc/ssl/certs/ca-certificates.crt /p5/build-ca.pem
RUN SSL_CERT_FILE=/p5/build-ca.pem TRG_PLAN_IMPORT_AZURE=1 python3 -I -B /p5/plan.py --freeze /p5/primary.jsonl
COPY h31/run.py h31/arm.py h31/print_pins.py h31/multi.py first/spool/dual.py /p5/
RUN python3 -I -B -c 'from pathlib import Path; p=Path("/p5/dual.py"); s=p.read_text(); assert s.count("q1/")==1; p.write_text(s.replace("q1/","h31/"))'
USER 10001:10001
RUN python3 -I -B /p5/plan.py --check && python3 -I -B /p5/print_pins.py
RUN REGISTRY=preflight.azurecr.io REVISION=fbbe36f0450b16edbddd7a778e88f06ff787d1d7 python3 -I -B -c "import sys;sys.path.insert(0,'/p5');import run; p=run.arm.main_pair();x=run.inputs(p,1);print('H31_RUNTIME',x['version'],x['operator_sha256'])"
