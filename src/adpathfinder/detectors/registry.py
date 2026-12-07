"""Central place that knows about every detector. The CLI's `analyze`
command (and tests) go through here rather than importing each
detector module individually, so adding a new detector is a one-line
change."""
from __future__ import annotations

from ..models import DomainSnapshot, Finding
from .acl_detector import ACLDetector
from .delegation_detector import DelegationDetector
from .kerberoast_detector import KerberoastDetector
from .privilege_detector import PrivilegeDetector
from .service_account_detector import ServiceAccountDetector

ALL_DETECTORS = [
    ACLDetector(),
    DelegationDetector(),
    KerberoastDetector(),
    PrivilegeDetector(),
    ServiceAccountDetector(),
]


def run_all_detectors(snapshot: DomainSnapshot, rules: dict) -> list[Finding]:
    findings: list[Finding] = []
    for detector in ALL_DETECTORS:
        findings.extend(detector.run(snapshot, rules))
    # Stable ordering: most severe first, then by affected object name.
    findings.sort(key=lambda f: (-f.severity.rank, f.affected_object_name))
    return findings
