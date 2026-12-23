"""OpenDRP platform core.

``__version__`` is the single source of truth for the platform version. The
FastAPI app, the ``/api/v1/health`` payload and the release notes all read it
from here. The consistency check compares platform metadata, including the
frontend manifest and lockfile, separately from the three SDK declarations.
"""

__version__ = "0.12.2"
