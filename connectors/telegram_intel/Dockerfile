FROM python:3.15-slim

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Shared SDK first (cached layer).
COPY connectors/base/requirements.txt /opt/sdk-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/sdk-requirements.txt
COPY connectors/base /opt/sdk
RUN pip install --no-cache-dir --no-deps --no-build-isolation /opt/sdk

COPY connectors/telegram_intel/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt

COPY connectors/telegram_intel/main.py /app/main.py

RUN useradd --system --uid 10001 connector \
    && mkdir -p /var/lib/telegram-intel \
    && chown -R connector:connector /var/lib/telegram-intel
USER connector

ENV PYTHONUNBUFFERED=1 \
    CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,sys,time; p=os.environ.get('CONNECTOR_LIVENESS_FILE','/tmp/opendrp-connector-alive'); sys.exit(0 if os.path.exists(p) and time.time()-os.path.getmtime(p) < 90 else 1)"

CMD ["python", "main.py"]
