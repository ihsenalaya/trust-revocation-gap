FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS builder
ENV GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org GOTOOLCHAIN=local GOFLAGS=-mod=mod
WORKDIR /work
COPY multitrust/fetch.py fetch.py
RUN python3 -c 'from fetch import fetch; fetch(("operator/config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml","47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe"))'
RUN go mod init trg.invalid/crd && go get sigs.k8s.io/yaml@v1.4.0 && go mod verify
COPY ata1/convert.go convert.go
RUN go run convert.go
COPY first first
COPY ata1/install.py ata1/report.py ata1/render.py ./
RUN python3 -I -B -S render.py
FROM scratch
COPY --from=builder /release/ /
