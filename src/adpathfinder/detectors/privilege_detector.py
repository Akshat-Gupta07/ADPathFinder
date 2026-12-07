"""Detects privileged-group-membership risks and inactive privileged
accounts (spec Module B items 1, 15).

2026-11 architecture review addition: a "hidden primary group" check.
AD has two independent group-membership mechanisms — the `member`/
`memberOf` attribute pair, and an object's `primaryGroupID` (a RID
referencing a group WITHOUT that group ever listing the object in its
own `member` attribute). Setting a low-privileged user's
primaryGroupID to 512 (Domain Admins) makes them a Domain Admin while
staying completely invisible to any tool — including, previously,
this one — that only reads `memberOf`/`member`. This detector now
flags that specific pattern explicitly, in addition to the structural
MemberOf edge that graph/relationships.py now also emits for it.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..models import Confidence, Finding, Severity
from .base import Detector, make_finding_id


def _rid_from_sid(sid: str) -> int | None:
    if not sid:
        return None
    try:
        return int(sid.rsplit("-", 1)[-1])
    except (ValueError, IndexError):
        return None


class PrivilegeDetector(Detector):
    name = "privilege_detector"

    def run(self, snapshot, rules: dict) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._privileged_membership(snapshot, rules))
        findings.extend(self._inactive_privileged(snapshot, rules))
        findings.extend(self._hidden_primary_group_membership(snapshot, rules))
        return findings

    def _hidden_primary_group_membership(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("privileged_group_membership", {})
        if not cfg.get("enabled", True):
            return []

        rid_to_group = {}
        for g in snapshot.groups:
            rid = _rid_from_sid(g.sid)
            if rid is not None:
                rid_to_group[rid] = g

        out: list[Finding] = []
        for principal in list(snapshot.users) + list(snapshot.computers):
            primary_group_id = getattr(principal, "primary_group_id", None)
            if primary_group_id is None:
                continue
            group = rid_to_group.get(primary_group_id)
            if group is None or not group.is_privileged:
                continue
            if principal.distinguished_name in group.members:
                continue  # also explicitly listed — not "hidden", the normal membership finding already covers it

            principal_name = getattr(principal, "sam_account_name", principal.distinguished_name)
            out.append(
                Finding(
                    finding_id=make_finding_id(self.name, principal.distinguished_name, "hidden_primary_group"),
                    title=f"Hidden privileged membership via primaryGroupID: {principal_name} -> {group.name}",
                    affected_object=principal.distinguished_name,
                    affected_object_name=principal_name,
                    detector=self.name,
                    detection_logic=(
                        f"primaryGroupID={primary_group_id} resolves (by RID match on the group's SID) "
                        f"to the privileged group '{group.name}', but this principal's DN does NOT appear "
                        f"in that group's own 'member' attribute. This is a valid, fully-effective AD "
                        f"membership mechanism that is invisible to any review relying only on "
                        f"memberOf/member attributes."
                    ),
                    supporting_attributes=["primaryGroupID", "objectSid (of the resolved group)"],
                    evidence=[
                        f"{principal_name}.primaryGroupID = {primary_group_id}",
                        f"Resolved group: {group.name} ({group.sid})",
                        f"Not present in {group.name}.member",
                    ],
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    cwe_reference="CWE-269",
                    security_impact=(
                        f"This principal has the full effective privileges of '{group.name}' membership "
                        f"right now, but would not appear in a group-membership export, an 'Effective "
                        f"Members' report in ADUC, or any audit that checks only memberOf/member. This is "
                        f"a well-known technique for establishing a stealthy backdoor administrator."
                    ),
                    remediation=(
                        f"Verify this primaryGroupID assignment is intentional. If not, reset it to the "
                        f"principal's legitimate primary group (RID 513 / Domain Users for a standard "
                        f"user account) immediately, then investigate how/when it was changed."
                    ),
                )
            )
        return out

    def _privileged_membership(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("privileged_group_membership", {})
        if not cfg.get("enabled", True):
            return []
        privileged_names = {g.lower() for g in cfg.get("privileged_groups", [])}
        severity = Severity(cfg.get("severity_base", "Medium"))

        group_by_dn = {g.distinguished_name: g for g in snapshot.groups}
        out: list[Finding] = []

        privileged_groups = [g for g in snapshot.groups if g.name.lower() in privileged_names or g.is_privileged]
        for group in privileged_groups:
            member_count = len(group.members)
            if member_count == 0:
                continue
            # Flag unusually large privileged-group membership as a finding
            # worth reviewing (not inherently a vulnerability, but a common
            # sign of privilege sprawl).
            if member_count > 5:
                out.append(
                    Finding(
                        finding_id=make_finding_id(self.name, group.distinguished_name, "large_membership"),
                        title=f"Privileged group '{group.name}' has {member_count} members",
                        affected_object=group.distinguished_name,
                        affected_object_name=group.name,
                        detector=self.name,
                        detection_logic=(
                            f"Group is in the configured privileged-groups list and currently "
                            f"has {member_count} direct members, above the review threshold of 5."
                        ),
                        supporting_attributes=["member"],
                        evidence=[f"Member count: {member_count}"],
                        severity=severity,
                        confidence=Confidence.CONFIRMED,
                        cwe_reference="CWE-269",
                        security_impact=(
                            "Large privileged-group membership increases the attack surface for "
                            "privilege escalation — compromising any one member yields full "
                            "membership-equivalent privilege, and large membership makes "
                            "least-privilege reviews harder to maintain."
                        ),
                        remediation=(
                            "Review membership against the principle of least privilege. Move "
                            "day-to-day accounts out of permanent privileged groups in favor of "
                            "just-in-time elevation (e.g. PAM / PIM) where available."
                        ),
                    )
                )
        return out

    def _inactive_privileged(self, snapshot, rules: dict) -> list[Finding]:
        cfg = rules.get("inactive_privileged_accounts", {})
        if not cfg.get("enabled", True):
            return []
        threshold_days = cfg.get("inactive_days", 90)
        severity = Severity(cfg.get("severity_base", "Low"))
        cutoff = datetime.now(timezone.utc) - timedelta(days=threshold_days)

        privileged_group_dns = {g.distinguished_name for g in snapshot.groups if g.is_privileged}

        out: list[Finding] = []
        for user in snapshot.users:
            is_privileged_member = bool(set(user.member_of) & privileged_group_dns) or bool(user.admin_count)
            if not is_privileged_member or not user.enabled:
                continue

            last_logon = user.last_logon
            is_stale = last_logon is None or (
                last_logon.tzinfo is not None and last_logon < cutoff
            )
            if not is_stale:
                continue

            out.append(
                Finding(
                    finding_id=make_finding_id(self.name, user.distinguished_name, "inactive"),
                    title=f"Inactive privileged account: {user.sam_account_name}",
                    affected_object=user.distinguished_name,
                    affected_object_name=user.sam_account_name,
                    detector=self.name,
                    detection_logic=(
                        f"Account is enabled, holds privileged-group membership or adminCount=1, "
                        f"and has not logged on within {threshold_days} days "
                        f"(lastLogonTimestamp={'never recorded' if last_logon is None else last_logon.isoformat()})."
                    ),
                    supporting_attributes=["lastLogonTimestamp", "memberOf", "adminCount"],
                    evidence=[f"Last logon: {last_logon.isoformat() if last_logon else 'never recorded'}"],
                    severity=severity,
                    confidence=Confidence.LIKELY,
                    cwe_reference="CWE-262",
                    security_impact=(
                        "Dormant privileged accounts are attractive targets — compromise may go "
                        "unnoticed longer, and the account owner may be less likely to notice "
                        "anomalous use."
                    ),
                    remediation=(
                        "Disable or remove the account if it is no longer needed. If it must "
                        "remain, remove privileged group membership and re-grant access only "
                        "when actively required."
                    ),
                )
            )
        return out
