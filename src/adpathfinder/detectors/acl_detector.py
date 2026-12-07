"""Detects dangerous ACL configurations (spec Module B items 2-8).

Covers: excessive privileges via GenericAll/GenericWrite/WriteDacl/
WriteOwner/Owns/ForceChangePassword, and the DCSync permission
combination (DS-Replication-Get-Changes + DS-Replication-Get-Changes-All
held together by the same trustee).

This reads only the ACEs already collected by permissions_collector —
it never queries anything itself, and it never asserts exploitability
beyond "principal X holds right Y on object Z", which is a direct,
confirmed fact from the directory's own access control data.

Correctness note (2026-11 review): the DCSync check below relies on
`permissions_collector.parse_security_descriptor` already having unioned
each trustee's rights across ALL of their underlying ACEs on the object
before this detector ever sees them — in real AD, DS-Replication-Get-
Changes and DS-Replication-Get-Changes-All are virtually always granted
as two *separate* ACEs (each extended right gets its own ACE), so a
check that only looked within a single ACE's rights (the pre-review
version of this detector) would almost never fire even when DCSync is
genuinely configured. See permissions_collector.py's module docstring
for the aggregation fix this depends on.
"""
from __future__ import annotations

from ..models import ADDomain, ADGroup, ADUser, ADComputer, Confidence, Finding, Severity
from .base import Detector, make_finding_id, severity_from_str

RIGHT_IMPACT = {
    "GenericAll": "Full control of the object — can reset passwords, modify group "
                  "membership, change security descriptors, or take over the object outright.",
    "GenericWrite": "Can modify most non-protected attributes, including scriptPath "
                     "(logon script) on users or servicePrincipalName, enabling "
                     "credential-theft or impersonation primitives.",
    "WriteDacl": "Can modify the object's own ACL to grant itself (or anyone) further "
                 "rights, including GenericAll, bypassing the original permission design.",
    "WriteOwner": "Can take ownership of the object, which implicitly grants the right "
                   "to modify its ACL afterward.",
    "DS-Replication-Get-Changes": "Half of the DCSync permission pair; combined with "
                                   "Get-Changes-All, allows requesting domain password hashes.",
    "DS-Replication-Get-Changes-All": "Half of the DCSync permission pair; combined with "
                                       "Get-Changes, allows requesting domain password hashes.",
    "Owns": "Object ownership carries an implicit, always-present right to rewrite the "
            "object's own DACL regardless of what the DACL currently says — functionally "
            "equivalent to WriteDacl even with no explicit WriteDacl ACE present.",
    "User-Force-Change-Password": "Can reset this account's password without knowing the "
                                    "current one and without triggering a lockout, enabling "
                                    "immediate, direct takeover of the account.",
}

CWE_BY_RIGHT = {
    "GenericAll": "CWE-269",
    "GenericWrite": "CWE-269",
    "WriteDacl": "CWE-732",
    "WriteOwner": "CWE-732",
    "Owns": "CWE-732",
    "User-Force-Change-Password": "CWE-620",
    "DS-Replication-Get-Changes": "CWE-269",
    "DS-Replication-Get-Changes-All": "CWE-269",
}

# Well-known SIDs/names that legitimately hold broad rights by design —
# excluded to reduce noise. (RID 512/519/-1-5-18 etc.)
DEFAULT_PRIVILEGED_PRINCIPALS = {
    "domain admins", "enterprise admins", "administrators", "system",
    "s-1-5-18", "s-1-5-32-544",
}


class ACLDetector(Detector):
    name = "acl_detector"

    def run(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("dangerous_acl", {})
        if not cfg.get("enabled", True):
            return []
        right_severity = {k: severity_from_str(v) for k, v in cfg.get("rights", {}).items()}

        findings: list[Finding] = []
        # Includes the domain root object — DCSync rights are granted
        # there in real AD, not on an arbitrary group (2026-11 review).
        all_objects: list[ADUser | ADGroup | ADComputer | ADDomain] = (
            list(snapshot.users) + list(snapshot.groups) + list(snapshot.computers) + [snapshot.domain]
        )

        for obj in all_objects:
            obj_name = getattr(obj, "sam_account_name", None) or getattr(obj, "name", "")
            obj_dn = obj.distinguished_name

            for ace in obj.acl:
                trustee = (ace.trustee_name or ace.trustee_sid or "").strip().lower()
                if trustee in DEFAULT_PRIVILEGED_PRINCIPALS:
                    continue

                # DCSync requires BOTH replication rights together.
                rights_set = set(ace.rights)
                has_dcsync = {"DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"} <= rights_set

                for right in ace.rights:
                    if right not in right_severity:
                        continue
                    severity = right_severity.get(right, Severity.MEDIUM)
                    findings.append(
                        Finding(
                            finding_id=make_finding_id(self.name, obj_dn, f"{ace.trustee_sid}:{right}"),
                            title=f"{right} granted to '{ace.trustee_name or ace.trustee_sid}' on '{obj_name}'",
                            affected_object=obj_dn,
                            affected_object_name=obj_name,
                            detector=self.name,
                            detection_logic=(
                                f"Parsed nTSecurityDescriptor DACL on '{obj_dn}' and found an ALLOW ACE "
                                f"granting '{right}' to a non-default-privileged trustee."
                            ),
                            supporting_attributes=["nTSecurityDescriptor"],
                            evidence=[
                                f"Trustee: {ace.trustee_name or ace.trustee_sid}",
                                f"Right: {right}",
                                f"ACE type: {ace.ace_type}, inherited={ace.inherited}",
                            ],
                            severity=severity,
                            confidence=Confidence.CONFIRMED,
                            cwe_reference=CWE_BY_RIGHT.get(right),
                            security_impact=RIGHT_IMPACT.get(right, "Elevated control over the object."),
                            remediation=(
                                f"Review why '{ace.trustee_name or ace.trustee_sid}' holds '{right}' on "
                                f"'{obj_name}'. Remove the ACE if it is not required by an approved "
                                f"delegation model; if required, document it and monitor for changes."
                            ),
                        )
                    )

                if has_dcsync:
                    findings.append(
                        Finding(
                            finding_id=make_finding_id(self.name, obj_dn, f"{ace.trustee_sid}:dcsync"),
                            title=f"DCSync rights granted to '{ace.trustee_name or ace.trustee_sid}'",
                            affected_object=obj_dn,
                            affected_object_name=obj_name,
                            detector=self.name,
                            detection_logic=(
                                "Trustee holds both DS-Replication-Get-Changes and "
                                "DS-Replication-Get-Changes-All on the domain object, the "
                                "permission combination required to perform a DCSync "
                                "replication request."
                            ),
                            supporting_attributes=["nTSecurityDescriptor"],
                            evidence=[f"Trustee: {ace.trustee_name or ace.trustee_sid}"],
                            severity=Severity.CRITICAL,
                            confidence=Confidence.CONFIRMED,
                            cwe_reference="CWE-269",
                            security_impact=(
                                "A principal with these rights can request directory replication "
                                "data, including password hashes for every account in the domain, "
                                "without needing to compromise a domain controller directly."
                            ),
                            remediation=(
                                "Restrict DS-Replication-Get-Changes / Get-Changes-All to domain "
                                "controllers and explicitly authorized replication accounts only."
                            ),
                        )
                    )
        return findings
