FROM docker.io/library/golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /work
ENV GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local GOWORK=off GOENV=off CGO_ENABLED=0 GOMAXPROCS=2 GOMEMLIMIT=1900MiB
COPY toolchain.sh ./
RUN echo 'c07ad0192a5eec754975ada4404a4c1f3a532a75e7f182bb80bd12bd6bb594fd  toolchain.sh' | sha256sum --quiet -c - && bash toolchain.sh
ENV LD_LIBRARY_PATH=/tools/usr/lib/x86_64-linux-gnu:/tools/lib/x86_64-linux-gnu:/tools/usr/lib/llvm-15/lib CLANG=/tools/usr/lib/llvm-15/bin/clang
COPY src ./src
COPY SHA256SUMS compile.sh ./
RUN bash compile.sh agent /out

FROM scratch
COPY --from=build /out/trg-agent /trg-agent
COPY --from=build /out/trg31.o /trg31.o
USER 0:0
ENTRYPOINT ["/trg-agent"]
CMD ["run"]
