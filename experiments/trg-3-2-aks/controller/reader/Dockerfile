# Build context contains these three sources and this Dockerfile only.
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /work
ENV CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local
COPY main.go main_test.go ./
COPY fence.go ./internal/fence32/fence.go
RUN echo 'd566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6  internal/fence32/fence.go' | sha256sum --quiet -c - &&     go mod init trg32/reader && go vet ./... && go test -count=1 ./... &&     go build -mod=readonly -trimpath -buildvcs=false -o /reader . && sha256sum /reader
FROM scratch
COPY --from=build /reader /reader
USER 10001:10001
ENTRYPOINT ["/reader"]
