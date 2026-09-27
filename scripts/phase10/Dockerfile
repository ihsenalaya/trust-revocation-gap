FROM python:3.12-slim
RUN pip install --no-cache-dir cryptography==48.0.1
COPY evidence_source.py /app/evidence_source.py
WORKDIR /app
EXPOSE 8765
ENTRYPOINT ["python3", "evidence_source.py"]
