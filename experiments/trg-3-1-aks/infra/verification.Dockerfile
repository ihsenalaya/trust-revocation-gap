FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
WORKDIR /work
COPY control/ control/
COPY kinfer/ kinfer/
COPY metering/ metering/
COPY kyverno/plan.jsonl kyverno/plan.jsonl
COPY nodecheck/ nodecheck/
COPY qualification/ qualification/
COPY terraform/ terraform/
COPY infra/check-public.py infra/
COPY evidence/ evidence/
RUN python3 -I -B -S control/test_admit.py && python3 -I -B -S control/test_facts.py
RUN python3 -I -B -S kinfer/test_infer.py && python3 -I -B -S metering/test_estimate.py
RUN python3 -I -B -S infra/check-public.py
