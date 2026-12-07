"""Shared helpers for detection modules.

Every detector is a pure function: (DomainSnapshot, rules_config) ->
list[Finding]. No detector touches the network or mutates the snapshot.
This is what makes "unit test every detector against a synthetic
dataset with known positive and negative cases" (spec section 9)
straightforward — just construct a DomainSnapshot in memory and assert
on the findings list.
"""
from __future__ import annotations

import hashlib

from ..models import Confidence, Finding, Severity


def make_finding_id(detector: str, affected_object: str, suffix: str = "") -> str:
    """Deterministic finding ID so re-running collection on an unchanged
    domain produces stable IDs (useful for snapshot diffing, section 6)."""
    basis = f"{detector}:{affected_object}:{suffix}"
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:10]
    return f"{detector.upper()}-{digest}"


def severity_from_str(value: str, default: Severity = Severity.MEDIUM) -> Severity:
    try:
        return Severity(value)
    except ValueError:
        return default


class Detector:
    """Base class — mainly exists to document the contract and give
    detectors a consistent `name` for finding IDs and logging."""

    name: str = "base"

    def run(self, snapshot, rules: dict) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError
