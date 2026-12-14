FROM python:3.12-slim

WORKDIR /app
COPY connectors/base/requirements.txt /opt/sdk-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/sdk-requirements.txt
COPY connectors/base /opt/sdk
RUN pip install --no-cache-dir --no-deps --no-build-isolation /opt/sdk
COPY connectors/dns_security/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt
# curl + ca-certificates are required by the bundled dns-tlsprobe worker.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY connectors/open_feeds/main.py /app/open_feeds_worker.py
COPY connectors/ctlogs/main.py /app/ctlogs_worker.py
COPY connectors/brand_appstore/main.py /app/brand_appstore_worker.py
COPY connectors/hudsonrock/main.py /app/hudsonrock_worker.py
COPY connectors/dns_security/main.py /app/dns_security_worker.py
COPY connectors/dns_security/tls_probe.py /app/tls_probe.py
COPY connectors/core/main.py /app/main.py
RUN useradd --system --uid 10001 connector
USER connector
ENV PYTHONUNBUFFERED=1 CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,sys,time; p=os.environ.get('CONNECTOR_LIVENESS_FILE'); sys.exit(0 if p and os.path.exists(p) and time.time()-os.path.getmtime(p)<90 else 1)"
CMD ["python", "main.py"]
