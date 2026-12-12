"""Shared exception types."""

from __future__ import annotations


class ConfigError(ValueError):
    """A setting (usually an environment variable) is missing or invalid.

    Messages name the variable and the problem. They never contain secret values,
    so they are safe to print and log.
    """
