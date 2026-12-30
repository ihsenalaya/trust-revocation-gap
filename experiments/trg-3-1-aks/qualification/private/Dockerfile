# SPDX-License-Identifier: Apache-2.0
FROM mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545
WORKDIR /opt/trg
COPY qualification/aks.py qualification/inventory.py qualification/permissions.py qualification/recipe.py /opt/trg/qualification/
COPY qualification/private/*.py /opt/trg/qualification/private/
COPY networkpath/probe.py /opt/trg/networkpath/
COPY storage/*.py /opt/trg/storage/
COPY bufferimage/pod.py bufferimage/qualify.py bufferimage/receipt.py /opt/trg/bufferimage/
USER 10001:10001
RUN ["python3","-I","-B","-S","/opt/trg/qualification/private/test_private.py","-v"]
ENTRYPOINT ["python3","-I","-B","-S","/opt/trg/qualification/private/test_private.py","-v"]
