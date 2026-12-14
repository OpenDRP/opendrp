FROM python:3.12-slim

WORKDIR /app
COPY connectors/base/requirements.txt /opt/sdk-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/sdk-requirements.txt
COPY connectors/base /opt/sdk
RUN pip install --no-cache-dir --no-deps --no-build-isolation /opt/sdk
# Additional hash-locked dependencies for bundled dns_security (dnspython) & shodan (mmh3)
COPY connectors/dns_security/requirements.txt /app/dns-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/dns-requirements.txt
COPY connectors/shodan/requirements.txt /app/shodan-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/shodan-requirements.txt
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Each connector sits in its own subdirectory so module-local helpers (e.g.
# live_check.py, providers.py, endpoint_providers.py) never collide.
COPY connectors/hibp/main.py /app/hibp/main.py
COPY connectors/shodan/main.py connectors/shodan/live_check.py /app/shodan/
COPY connectors/dns_security/main.py connectors/dns_security/tls_probe.py /app/dns_security/
COPY connectors/intelligence/main.py connectors/intelligence/providers.py connectors/intelligence/live_check.py /app/intelligence/
COPY connectors/exposure_endpoints/main.py connectors/exposure_endpoints/endpoint_providers.py connectors/exposure_endpoints/live_check.py /app/exposure_endpoints/
COPY connectors/github_leaks/main.py /app/github_leaks/main.py
COPY connectors/brand_search/main.py /app/brand_search/main.py
COPY connectors/brand_youtube/main.py /app/brand_youtube/main.py
COPY connectors/brand_apify/main.py /app/brand_apify/main.py
COPY connectors/opencti/main.py /app/opencti/main.py
COPY connectors/pro/main.py /app/main.py

RUN useradd --system --uid 10001 connector
USER connector
ENV PYTHONUNBUFFERED=1 CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,sys,time; p=os.environ.get('CONNECTOR_LIVENESS_FILE'); sys.exit(0 if p and os.path.exists(p) and time.time()-os.path.getmtime(p)<90 else 1)"
CMD ["python", "main.py"]
