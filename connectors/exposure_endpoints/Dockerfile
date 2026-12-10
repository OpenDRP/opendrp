FROM python:3.12-slim

# The base layer is upgraded, not just the packages this image asks for. The
# official `python:3.12-slim` carries a Debian trixie snapshot, and its
# point-release security fixes reach the archive only after Docker rebuilds that
# image: at 0.2.4 the snapshot shipped a `zlib1g` that Trivy reports as HIGH
# (CVE-2026-76844, CVE-2026-85091) with a fix already published as `+deb13u1`.
# The release workflow fails on a fixable HIGH, so nothing ships until this
# layer moves. `upgrade`, not `dist-upgrade`: only packages the base image
# already installed are moved, and no new package is added.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY connectors/base/requirements.txt /opt/sdk-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/sdk-requirements.txt
COPY connectors/base /opt/sdk
RUN pip install --no-cache-dir --no-deps --no-build-isolation /opt/sdk
COPY connectors/exposure_endpoints/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt
COPY connectors/exposure_endpoints/main.py connectors/exposure_endpoints/endpoint_providers.py /app/
RUN useradd --system --uid 10001 connector
USER connector
ENV PYTHONUNBUFFERED=1 CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,sys,time; p=os.environ.get('CONNECTOR_LIVENESS_FILE'); sys.exit(0 if p and os.path.exists(p) and time.time()-os.path.getmtime(p)<90 else 1)"
CMD ["python", "main.py"]
