ARG REGISTRY
FROM ${REGISTRY}/trg/hc-operator@sha256:0ddb7c1e71bb99825b0fdf38bc23e5cb110d26ec11493713621c193ddf6c1149 AS operator
FROM ${REGISTRY}/trg/h31-pilot@sha256:7d4183221df485ab665db7c2639910dd1e90fc9c66e7a442d327c0bc86fe5b3d
USER 0
COPY --from=operator /trg-p5 /trg-p5
COPY --from=operator /operator.sha256 /p5/operator.sha256
COPY hc/run.py hc/arm.py hc/print_pins.py hc/plan.py hc/multi.py first/spool/dual.py /p5/
RUN python3 -I -B -c 'from pathlib import Path; p=Path("/p5/dual.py"); s=p.read_text(); assert s.count("q1/")==1; p.write_text(s.replace("q1/","hc/"))'
USER 10001:10001
RUN python3 -I -B /p5/plan.py --check && python3 -I -B /p5/print_pins.py
RUN REGISTRY=preflight.azurecr.io REVISION=d648916234ed37ac8bd332c1f79e9fa0be209172 python3 -I -B -c "import sys;sys.path.insert(0,'/p5');import run,plan; p=run.arm.main_pair(plan.first_pair()['pair_id']);x=run.inputs(p,1);print('HC_RUNTIME',x['version'],x['operator_sha256'])"
