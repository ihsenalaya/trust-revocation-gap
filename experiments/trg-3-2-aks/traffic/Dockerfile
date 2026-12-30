# Build context: Dockerfile, main.go, traffic_test.go, pinned go.mod and go.sum.
ARG REGISTRY
FROM ${REGISTRY}/trg/agent@sha256:f49eca138d8206b5492262d4555dcbf75e9b2778320efe03213062c610cd1197 AS native
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /work
ENV CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY --from=native /trg31.o /work/trg31.o
COPY go.mod go.sum main.go traffic_test.go ./
RUN go mod download && go mod verify && go vet ./... && go test -count=1 ./... && go build -trimpath -buildvcs=false -o /trg32-tcp . && sha256sum trg31.o /trg32-tcp
FROM scratch
COPY --from=build /trg32-tcp /traffic
USER 10001:10001
ENTRYPOINT ["/traffic"]
