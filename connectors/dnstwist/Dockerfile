FROM python:3.12-slim

# dnstwist binary + its dictionary. The Debian package only Recommends
# python3-dnspython (skipped by --no-install-recommends), yet the CLI's
# shebang points at the system python and hard-fails at runtime with
# "missing DNSPython library" without it — install it explicitly.
#
# dnstwist is pinned to the exact Debian version, and the connector refuses to run
# any job whose `dnstwist --version` reports another release
# (`_EXPECTED_DNSTWIST_VERSION` in main.py, checked by
# tests/test_dnstwist_cli_version.py). The CLI is not an implementation detail here:
# the connector parses its JSON, uses its fuzzer vocabulary and depends on its
# resolved-address dictionary, so a different release can return fewer look-alikes
# for the same domain — a change that would otherwise arrive silently in a rebuild.
# The pin is a Debian version; a base-image bump whose archive serves another one
# fails the build rather than the scan.
# The base layer is upgraded before the pin is installed (reason:
# `connectors/hibp/Dockerfile`), so the pinned install is the last thing apt
# does here and the upgrade cannot move dnstwist off the release that
# `_EXPECTED_DNSTWIST_VERSION` names.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends dnstwist=0~20250130-1 python3-dnspython \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Shared SDK first (cached layer).
COPY connectors/base/requirements.txt /opt/sdk-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/sdk-requirements.txt
COPY connectors/base/pyproject.toml connectors/base/LICENSE /opt/sdk/
COPY connectors/base/opendrp_connector/__init__.py \
     connectors/base/opendrp_connector/base.py \
     connectors/base/opendrp_connector/contract.py \
     connectors/base/opendrp_connector/network.py \
     connectors/base/opendrp_connector/provider.py /opt/sdk/opendrp_connector/
RUN --network=none --mount=type=bind,source=LICENSE,target=/tmp/check/LICENSE \
    --mount=type=bind,source=scripts/check_elv2.py,target=/tmp/check/scripts/check_elv2.py \
    python /tmp/check/scripts/check_elv2.py /opt/sdk/LICENSE && \
    pip install --no-index --no-cache-dir --no-deps --no-build-isolation /opt/sdk

COPY connectors/dnstwist/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt

COPY connectors/dnstwist/main.py /app/main.py

# Non-root runtime user.
RUN useradd --system --uid 10001 connector
RUN --network=none --mount=type=bind,source=backend/distribution,target=/kit \
    python /kit/bundle.py --install connector-dnstwist --output /usr/share/doc/opendrp
USER connector

ENV PYTHONUNBUFFERED=1 \
    CONNECTOR_LIVENESS_FILE=/tmp/opendrp-connector-alive

# Liveness, read from the file the SDK's watchdog task touches. The file is
# written on its own timer rather than by the poll loop, so dnstwist's long
# scans do not read as a dead container; a stale file means the event loop
# stopped running. 90 s is roughly eighteen missed writes at the default 5 s
# poll interval.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,sys,time; p=os.environ.get('CONNECTOR_LIVENESS_FILE','/tmp/opendrp-connector-alive'); sys.exit(0 if os.path.exists(p) and time.time()-os.path.getmtime(p) < 90 else 1)"

CMD ["python", "main.py"]
