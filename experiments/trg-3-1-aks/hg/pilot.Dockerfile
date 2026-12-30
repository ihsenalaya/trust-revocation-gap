ARG REGISTRY
FROM ${REGISTRY}/trg/hc-operator@sha256:8509fa7e16acd39e62412a7f5372b3e50e258237bea91ec79bb61afd741fb65e AS operator
FROM ${REGISTRY}/trg/h31-pilot@sha256:7d4183221df485ab665db7c2639910dd1e90fc9c66e7a442d327c0bc86fe5b3d
USER 0
COPY --from=operator /trg-p5 /trg-p5
COPY --from=operator /operator.sha256 /p5/operator.sha256
COPY hc/run.py hc/arm.py hc/print_pins.py hc/plan.py hc/multi.py first/spool/dual.py /p5/
RUN python3 -I -B -c 'from pathlib import Path; p=Path("/p5/dual.py"); s=p.read_text(); assert s.count("q1/")==1; p.write_text(s.replace("q1/","hc/"))'
USER 10001:10001
RUN python3 -I -B /p5/plan.py --check && python3 -I -B /p5/print_pins.py
RUN REGISTRY=preflight.azurecr.io REVISION=f79bb7cec6a0931e0cb0e83e212b68ce9b91071d python3 -I -B -c "import sys;sys.path.insert(0,'/p5');import run,plan; p=run.arm.main_pair(plan.first_pair()['pair_id']);x=run.inputs(p,1);print('HC_RUNTIME',x['version'],x['operator_sha256'])"
