# SPDX-License-Identifier: Apache-2.0
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
ARG TRG_GIT_SHA
LABEL org.opencontainers.image.source="https://github.com/ihsenalaya/trust-revocation-gap" \
      org.opencontainers.image.revision="${TRG_GIT_SHA}" \
      org.opencontainers.image.title="trg-buffer"
ENV TRG_GIT_SHA=${TRG_GIT_SHA}
WORKDIR /opt/trg
COPY storage/*.py storage/*.yaml storage/*.sh /opt/trg/storage/
COPY bufferimage/qualify.py bufferimage/pod.py bufferimage/receipt.py bufferimage/test_buffer.py bufferimage/check_image.py /opt/trg/bufferimage/
USER 10001:10001
RUN ["python3", "-I", "-B", "-S", "/opt/trg/bufferimage/check_image.py"]
ENTRYPOINT ["python3", "-I", "-B", "-S", "/opt/trg/storage/monitor.py"]
CMD ["serve"]
