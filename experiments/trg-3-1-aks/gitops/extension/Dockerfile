FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65
WORKDIR /work
COPY terraform/powercheck/resume-stop.json ./
COPY gitops/extension/main.tf gitops/extension/extension.json gitops/extension/pins.json gitops/extension/release.py ./
COPY first/recovery-watch.json gitops/extension/q1.json gitops/extension/runq.ps1 gitops/extension/recover.ps1 ./
COPY first /q1
RUN python3 -I -B -S /q1/render.py --check
RUN python3 -I -B -S release.py
