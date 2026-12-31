FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /work
ENV CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS=-mod=readonly
COPY . .
RUN sha256sum --strict --quiet -c SHA256SUMS && go vet ./... && go test -count=1 ./... && go build -trimpath -buildvcs=false -o /admission32 . && sha256sum /admission32
FROM scratch
COPY --from=build /admission32 /admission32
USER 10001:10001
ENTRYPOINT ["/admission32"]
CMD ["signer"]
