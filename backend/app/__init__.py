"""OpenDRP platform core.

``__version__`` is the single source of truth for the platform version. The
FastAPI app, the ``/api/v1/health`` payload and the release notes all read it
from here, and ``scripts/check_version_consistency.py`` fails the build if this
file, ``backend/pyproject.toml``, the newest ``CHANGELOG.md`` entry, the
connector SDK (its ``__version__``, the ``SDK_VERSION`` a connector registers as
its ``api_version``, and its own package metadata) or ``frontend/package.json``
disagree. Six copies of a version string is how a running instance reports a
version that was never released — or a connector reports a release the core it
was built with never had.
"""

__version__ = "0.11.1"
