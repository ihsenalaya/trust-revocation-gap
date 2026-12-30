ARG REGISTRY
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
ENV TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOMEMLIMIT=1900MiB \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
WORKDIR /parent
COPY p5q/fetch.py /extension/fetch.py
RUN set -eu; \
    test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = linux/amd64; \
    test "$(go env GOVERSION)" = go1.27.5; \
    python3 -I -B -S /extension/fetch.py "$TRG_GIT_SHA"
COPY multitrust /multi
COPY hc/extend.py /extension/extend.py
COPY adaptive88/multitrust.sha256 adaptive88/adaptive88.patch /extension/
COPY adaptive88/tests /extension/tests
WORKDIR /parent/operator
RUN set -eu; \
    (cd /multi && sha256sum --strict --quiet -c /extension/multitrust.sha256); \
    sha256sum --strict --quiet -c ../operator-inputs.sha256; \
    python3 -I -B /extension/extend.py; \
    git apply --unidiff-zero --check /extension/adaptive88.patch; \
    git apply --unidiff-zero /extension/adaptive88.patch; \
    cp /extension/tests/controller_test.go internal/controller/adaptive88_test.go; \
    cp /extension/tests/fleet_test.go internal/fleet/adaptive88_test.go; \
    go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /adaptive88 ./cmd; \
    go mod verify; \
    echo '9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715  /adaptive88' | sha256sum -c -
COPY adaptive88/window/window.patch adaptive88/window/window.go adaptive88/window/window_test.go /extension/
COPY adaptive88/saturation/saturation.patch adaptive88/saturation/saturation.go adaptive88/saturation/saturation_test.go /extension/
RUN set -eu; \
    git apply --unidiff-zero --check /extension/window.patch; \
    git apply --unidiff-zero /extension/window.patch; \
    cp /extension/window.go /extension/window_test.go internal/controller/; \
    git apply --unidiff-zero --check /extension/saturation.patch; \
    git apply --unidiff-zero /extension/saturation.patch; \
    cp /extension/saturation.go /extension/saturation_test.go internal/controller/; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /saturation ./cmd; \
    go mod verify; \
    echo '2160795dc1788cee38cf21869fbd82cdcce884e897f92d72f1a9d976dcd1cf43  /saturation' | sha256sum -c -
COPY adaptive88/deadlines/deadlines.patch adaptive88/deadlines/deadlines.go adaptive88/deadlines/deadlines_test.go /extension/
RUN set -eu; \
    git apply --unidiff-zero --check /extension/deadlines.patch; \
    git apply --unidiff-zero /extension/deadlines.patch; \
    cp /extension/deadlines.go /extension/deadlines_test.go internal/fleet/; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /deadlines ./cmd; \
    go mod verify; \
    echo '5e7b9b0f8fd0a6cae6f03a489592ecc89c4b14c5164f65a96e8252361ad7cd01  /deadlines' | sha256sum -c -
FROM ${REGISTRY}/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
COPY --from=build /deadlines /deadlines
USER 10001:10001
RUN python3 -I -B -c "import hashlib,pathlib; assert [hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest() for f in ('/trg-p5','/deadlines')]==['2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7','5e7b9b0f8fd0a6cae6f03a489592ecc89c4b14c5164f65a96e8252361ad7cd01']"
