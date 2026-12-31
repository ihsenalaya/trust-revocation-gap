FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /work
ENV GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local GOWORK=off GOENV=off CGO_ENABLED=0 GOMAXPROCS=2 GOMEMLIMIT=1900MiB
COPY src ./src
COPY operator ./operator
COPY SHA256SUMS compile.sh ./
RUN bash compile.sh control /out

FROM scratch
COPY --from=build /out/operator32 /operator32
COPY --from=build /out/admission32 /admission32
USER 10001:10001
ENTRYPOINT ["/admission32"]
CMD ["gate"]
