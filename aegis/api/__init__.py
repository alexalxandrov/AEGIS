"""Lazy public factory for the local FastAPI application."""
from __future__ import annotations

from typing import Any


def create_app(*args: Any, **kwargs: Any):
    """Build the ASGI application, reporting an actionable dependency error."""
    try:
        import fastapi  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "FastAPI is required to run the AEGIS UI/API. Install requirements.txt."
        ) from exc
    from .app import create_app as factory
    return factory(*args, **kwargs)


__all__ = ["create_app"]
