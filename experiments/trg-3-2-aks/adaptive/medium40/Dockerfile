ARG REGISTRY
FROM ${REGISTRY}/trg/adaptive88h@sha256:66b63444133d92dca2c4a071ea944da3fc36554e4d59c20f26f7a83a29543ebb
COPY adaptive88i /adaptive88i
USER 0
RUN chmod 0555 /adaptive88i
USER 10001:10001
RUN echo 'f0445ded7ca05e7c30342b6ad9a67a78cfcb048cbb9a153cee1e6df0c3f98d5c  /adaptive88i' | sha256sum -c -
