"""Exception hierarchy for ADPathFinder.

Keeping these distinct lets the CLI give specific, actionable error
messages instead of a bare traceback, and lets callers catch narrowly.
"""
from __future__ import annotations


class ADPathFinderError(Exception):
    """Base class for all ADPathFinder errors."""


class ScopeViolationError(ADPathFinderError):
    """Raised when an operation would target a domain outside the
    authorized scope and --force was not supplied."""


class LDAPConnectionError(ADPathFinderError):
    """Raised when a connection to the directory cannot be established
    (network, TLS, or bind-protocol failure — never a bad-password
    message, which is reported generically to avoid oracle behavior)."""


class LDAPAuthenticationError(ADPathFinderError):
    """Raised when authentication to the directory fails."""


class LDAPQueryError(ADPathFinderError):
    """Raised when a search/query against the directory fails."""


class DataValidationError(ADPathFinderError):
    """Raised when collected or loaded data fails schema validation."""


class GraphConstructionError(ADPathFinderError):
    """Raised when the attack relationship graph cannot be built from
    the available data (e.g. missing required node references)."""


class PathAnalysisError(ADPathFinderError):
    """Raised when attack-path analysis cannot proceed, e.g. the
    requested source or target node does not exist in the graph."""


class ReportGenerationError(ADPathFinderError):
    """Raised when a report cannot be rendered or written to disk."""


class ConfigurationError(ADPathFinderError):
    """Raised for invalid or missing configuration values."""
