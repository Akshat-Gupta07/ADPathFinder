"""Detects potentially risky service accounts (spec Module B item 16).

A "service account" here is heuristically identified as a user object
with at least one SPN. We flag ones that combine risk factors: SPN +
privileged membership, SPN + non-expiring password indicators, or SPN +
very old password age — each on its own is often fine, but the
combination is what red-team and blue-team practice treats as worth a
closer look.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..models import Confidence, Finding, Severity
from .base import Detector, make_finding_id


class ServiceAccountDetector(Detector):
    name = "service_account_detector"

    def run(self, snapshot, rules: dict) -> list[Finding]:
        findings: list[Finding] = []
        privileged_group_dns = {g.distinguished_name for g in snapshot.groups if g.is_privileged}
        now = datetime.now(timezone.utc)

        for user in snapshot.users:
            if not user.service_principal_names or not user.enabled:
                continue

            risk_factors: list[str] = []
            is_privileged = bool(set(user.member_of) & privileged_group_dns) or bool(user.admin_count)
            if is_privileged:
                risk_factors.append("Account holds privileged group membership or adminCount=1")

            if user.password_last_set and user.password_last_set.tzinfo is not None:
                age_days = (now - user.password_last_set).days
                if age_days > 365:
                    risk_factors.append(f"Password has not been changed in {age_days} days")
            elif user.password_last_set is None:
                risk_factors.append("Password-last-set timestamp is missing or never recorded")

            if len(user.service_principal_names) > 3:
                risk_factors.append(
                    f"Account registers {len(user.service_principal_names)} SPNs, "
                    "an unusually broad service footprint for one identity"
                )

            if not risk_factors:
                continue

            severity = Severity.HIGH if is_privileged else Severity.MEDIUM
            findings.append(
                Finding(
                    finding_id=make_finding_id(self.name, user.distinguished_name, "risky_service_account"),
                    title=f"Potentially risky service account: {user.sam_account_name}",
                    affected_object=user.distinguished_name,
                    affected_object_name=user.sam_account_name,
                    detector=self.name,
                    detection_logic=(
                        "Account has registered SPNs (functions as a service account) and "
                        "exhibits one or more additional risk factors on top of the baseline "
                        "Kerberoasting exposure already reported separately."
                    ),
                    supporting_attributes=["servicePrincipalName", "pwdLastSet", "memberOf", "adminCount"],
                    evidence=risk_factors,
                    severity=severity,
                    confidence=Confidence.LIKELY,
                    cwe_reference="CWE-262",
                    security_impact=(
                        "Service accounts are frequently exempt from interactive password "
                        "policies and are rarely rotated, making them durable, high-value "
                        "targets — especially when combined with privileged access."
                    ),
                    remediation=(
                        "Migrate to Group Managed Service Accounts (gMSA) where possible. "
                        "Rotate static service-account passwords on a defined schedule and "
                        "apply least privilege to their group memberships."
                    ),
                )
            )
        return findings
