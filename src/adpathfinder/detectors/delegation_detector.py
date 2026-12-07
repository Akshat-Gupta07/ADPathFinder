"""Detects insecure Kerberos delegation configurations
(spec Module B items 11-13).

Unconstrained delegation, constrained delegation, and resource-based
constrained delegation (RBCD) are all legitimate AD features with
well-documented abuse paths when misconfigured. This module reports
*configuration state* only — it does not attempt to abuse any of these
mechanisms (no ticket requests, no RBCD attribute writes).
"""
from __future__ import annotations

from ..models import ADComputer, ADUser, Confidence, Finding, Severity
from .base import Detector, make_finding_id


class DelegationDetector(Detector):
    name = "delegation_detector"

    def run(self, snapshot, rules: dict) -> list[Finding]:
        findings: list[Finding] = []

        findings.extend(self._unconstrained(snapshot, rules))
        findings.extend(self._constrained(snapshot, rules))
        findings.extend(self._rbcd(snapshot, rules))
        return findings

    def _unconstrained(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("unconstrained_delegation", {})
        if not cfg.get("enabled", True):
            return []
        exclude_dcs = cfg.get("exclude_domain_controllers", True)
        severity = Severity(cfg.get("severity_base", "Critical"))

        out: list[Finding] = []
        principals: list[ADUser | ADComputer] = list(snapshot.users) + list(snapshot.computers)
        for obj in principals:
            if not getattr(obj, "trusted_for_delegation", False):
                continue
            if isinstance(obj, ADComputer) and exclude_dcs and obj.is_domain_controller:
                continue

            name = getattr(obj, "sam_account_name", "")
            out.append(
                Finding(
                    finding_id=make_finding_id(self.name, obj.distinguished_name, "unconstrained"),
                    title=f"Unconstrained delegation enabled on '{name}'",
                    affected_object=obj.distinguished_name,
                    affected_object_name=name,
                    detector=self.name,
                    detection_logic=(
                        "userAccountControl has TRUSTED_FOR_DELEGATION set (0x80000). Any "
                        "service ticket a user presents to this host/account is cached in "
                        "clear-usable form, including tickets for highly privileged users "
                        "who authenticate to it."
                    ),
                    supporting_attributes=["userAccountControl"],
                    evidence=["UAC flag TRUSTED_FOR_DELEGATION is set"],
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    cwe_reference="CWE-269",
                    security_impact=(
                        "If an attacker gains administrative control of this principal and a "
                        "privileged account (e.g. a Domain Admin) ever authenticates to it, the "
                        "attacker can extract and reuse that privileged account's Kerberos "
                        "ticket-granting ticket."
                    ),
                    remediation=(
                        "Disable unconstrained delegation. If delegation is genuinely required, "
                        "migrate to constrained delegation with protocol transition, scoped to "
                        "only the specific services needed."
                    ),
                )
            )
        return out

    def _constrained(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("constrained_delegation", {})
        if not cfg.get("enabled", True):
            return []
        severity = Severity(cfg.get("severity_base", "Medium"))

        out: list[Finding] = []
        principals: list[ADUser | ADComputer] = list(snapshot.users) + list(snapshot.computers)
        for obj in principals:
            targets = getattr(obj, "msds_allowed_to_delegate_to", [])
            if not targets:
                continue
            name = getattr(obj, "sam_account_name", "")
            protocol_transition = getattr(obj, "trusted_to_auth_for_delegation", False)
            out.append(
                Finding(
                    finding_id=make_finding_id(self.name, obj.distinguished_name, "constrained"),
                    title=f"Constrained delegation configured on '{name}'",
                    affected_object=obj.distinguished_name,
                    affected_object_name=name,
                    detector=self.name,
                    detection_logic=(
                        "msDS-AllowedToDelegateTo lists one or more target SPNs. "
                        + ("Protocol transition (S4U2Self) is also enabled, meaning this "
                           "principal can delegate on behalf of ANY user without that user "
                           "proving their identity first." if protocol_transition else
                           "Protocol transition is not enabled, limiting this to S4U2Proxy "
                           "with a real service ticket.")
                    ),
                    supporting_attributes=["msDS-AllowedToDelegateTo", "userAccountControl"],
                    evidence=[f"Allowed delegation targets: {', '.join(targets)}"],
                    severity=Severity.HIGH if protocol_transition else severity,
                    confidence=Confidence.CONFIRMED,
                    cwe_reference="CWE-269",
                    security_impact=(
                        f"If this principal is compromised, an attacker can impersonate "
                        f"arbitrary users to the services listed in msDS-AllowedToDelegateTo "
                        f"({', '.join(targets[:3])}{'...' if len(targets) > 3 else ''})."
                    ),
                    remediation=(
                        "Verify the delegation target list reflects an actual, current business "
                        "need. Disable protocol transition unless specifically required. Prefer "
                        "resource-based constrained delegation, which is easier to audit from "
                        "the resource side."
                    ),
                )
            )
        return out

    def _rbcd(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("rbcd", {})
        if not cfg.get("enabled", True):
            return []
        severity = Severity(cfg.get("severity_base", "High"))

        out: list[Finding] = []
        for comp in snapshot.computers:
            delegators = comp.msds_allowed_to_act_on_behalf_of_other_identity
            if not delegators:
                continue
            out.append(
                Finding(
                    finding_id=make_finding_id(self.name, comp.distinguished_name, "rbcd"),
                    title=f"Resource-based constrained delegation configured on '{comp.sam_account_name}'",
                    affected_object=comp.distinguished_name,
                    affected_object_name=comp.sam_account_name,
                    detector=self.name,
                    detection_logic=(
                        "msDS-AllowedToActOnBehalfOfOtherIdentity on this computer lists "
                        "one or more principals that are permitted to act on behalf of "
                        "other users when authenticating to this host."
                    ),
                    supporting_attributes=["msDS-AllowedToActOnBehalfOfOtherIdentity"],
                    evidence=[f"Permitted delegators: {', '.join(delegators)}"],
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    cwe_reference="CWE-269",
                    security_impact=(
                        "Any of the listed principals, if compromised, can impersonate "
                        "arbitrary domain users (including admins) to this computer — this "
                        "is the basis of the well-known RBCD privilege-escalation technique "
                        "when the listed principal is itself writable by a low-privileged user."
                    ),
                    remediation=(
                        "Confirm each listed delegator is a legitimate, intentionally "
                        "configured resource and not an artifact of a prior misconfiguration "
                        "or an object a low-privileged user could write to."
                    ),
                )
            )
        return out
