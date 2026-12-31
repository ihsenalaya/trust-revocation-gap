FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /work
ENV CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=off
COPY . .
RUN sha256sum --quiet -c SHA256SUMS && go test -count=1 ./... && go vet ./... && go build -trimpath -buildvcs=false -o /livegen . && sha256sum /livegen
FROM scratch
COPY --from=build /livegen /livegen
USER 10001:10001
ENTRYPOINT ["/livegen"]
