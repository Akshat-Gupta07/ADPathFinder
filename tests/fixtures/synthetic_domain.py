"""Synthetic AD dataset with deliberate, documented misconfigurations.

Used across unit and integration tests. Each object below is commented
with whether it is a POSITIVE case (should trigger a specific finding)
or a NEGATIVE case (should NOT trigger, to catch false positives).
"""
from __future__ import annotations

from adpathfinder.models import ACE, ADComputer, ADDomain, ADGroup, ADUser, DomainSnapshot


def build_synthetic_snapshot() -> DomainSnapshot:
    domain = ADDomain(
        name="lab.local",
        distinguished_name="DC=lab,DC=local",
        domain_controllers=["CN=DC01,OU=Domain Controllers,DC=lab,DC=local"],
        # POSITIVE: backup_svc holds BOTH DCSync rights together, on the
        # domain root itself — this is where DCSync is actually granted in
        # real AD (see models.ADDomain.acl), not on an arbitrary group.
        acl=[
            ACE(
                trustee_sid="S-1-5-21-1-2-3-3001", trustee_name="backup_svc",
                rights=["DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"],
            ),
        ],
    )

    groups = [
        ADGroup(
            name="Domain Admins",
            distinguished_name="CN=Domain Admins,CN=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-512",
            members=["CN=admin1,CN=Users,DC=lab,DC=local"],
            is_privileged=True,
            # POSITIVE: Help Desk (non-privileged) has GenericAll over Domain Admins.
            acl=[ACE(trustee_sid="S-1-5-21-1-2-3-2001", trustee_name="Help Desk", rights=["GenericAll"])],
        ),
        ADGroup(
            # POSITIVE target for the Owns ACE test below.
            name="Domain Controllers",
            distinguished_name="CN=Domain Controllers,OU=Domain Controllers,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-516",
            is_privileged=False,  # intentionally not in the privileged-groups list, to isolate the ACL finding
            # POSITIVE: helpdesk_owner OWNS the object (implicit WriteDacl-equivalent).
            acl=[
                ACE(trustee_sid="S-1-5-21-1-2-3-3002", trustee_name="helpdesk_owner", rights=["Owns"]),
            ],
        ),
        ADGroup(
            name="Help Desk",
            distinguished_name="CN=Help Desk,OU=Groups,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-2001",
            members=["CN=lowpriv,OU=Users,DC=lab,DC=local"],
        ),
        ADGroup(
            # NEGATIVE: ordinary group, no dangerous ACL, not privileged.
            name="Marketing",
            distinguished_name="CN=Marketing,OU=Groups,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-2002",
            members=["CN=lowpriv,OU=Users,DC=lab,DC=local"],
        ),
    ]

    users = [
        ADUser(
            sam_account_name="admin1",
            distinguished_name="CN=admin1,CN=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1000",
            admin_count=1,
            # NEGATIVE (hidden-admin check): primaryGroupID also resolves to
            # Domain Admins (512), but admin1 IS already explicitly listed
            # in the group's member attribute below — so this is ordinary,
            # fully-visible membership, not the "hidden" pattern, and must
            # NOT trigger the hidden-primary-group finding.
            primary_group_id=512,
            member_of=["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
        ),
        ADUser(
            # low-privileged starting identity for path analysis
            sam_account_name="lowpriv",
            distinguished_name="CN=lowpriv,OU=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1001",
            member_of=[
                "CN=Help Desk,OU=Groups,DC=lab,DC=local",
                "CN=Marketing,OU=Groups,DC=lab,DC=local",
            ],
        ),
        ADUser(
            # POSITIVE: enabled + SPN + privileged -> Critical Kerberoast finding
            sam_account_name="svc_sql",
            distinguished_name="CN=svc_sql,OU=Service,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1002",
            admin_count=1,
            service_principal_names=["MSSQLSvc/sql01.lab.local:1433"],
            member_of=["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
        ),
        ADUser(
            # POSITIVE: AS-REP roastable
            sam_account_name="legacy_svc",
            distinguished_name="CN=legacy_svc,OU=Service,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1003",
            does_not_require_preauth=True,
        ),
        ADUser(
            # NEGATIVE: disabled account with an SPN should NOT be flagged
            # Kerberoastable (ignore_disabled_accounts=True in default rules).
            sam_account_name="old_svc",
            distinguished_name="CN=old_svc,OU=Service,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1004",
            enabled=False,
            service_principal_names=["HTTP/old.lab.local"],
        ),
        ADUser(
            # NEGATIVE: plain user, no SPNs, no delegation, no dangerous ACL.
            sam_account_name="jsmith",
            distinguished_name="CN=jsmith,OU=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1005",
            member_of=["CN=Marketing,OU=Groups,DC=lab,DC=local"],
        ),
        ADUser(
            # POSITIVE: hidden admin — primaryGroupID resolves to Domain
            # Admins' RID (512) but this DN is NOT in Domain Admins' member
            # list. Invisible to memberOf/member-only tooling.
            sam_account_name="stealth_admin",
            distinguished_name="CN=stealth_admin,OU=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1006",
            primary_group_id=512,
        ),
        ADUser(
            # NEGATIVE: primaryGroupID resolves to a real group, but that
            # group is NOT privileged — should never fire the hidden-admin
            # finding (it only cares about privileged destinations).
            sam_account_name="normal_user",
            distinguished_name="CN=normal_user,OU=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1007",
            primary_group_id=2002,  # RID of the Marketing group (non-privileged) defined above
        ),
        ADUser(
            # POSITIVE: a target for the ForceChangePassword ACL test —
            # reset_bot can force-change THIS user's password directly.
            sam_account_name="exec_assistant",
            distinguished_name="CN=exec_assistant,OU=Users,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-1008",
            acl=[ACE(trustee_sid="S-1-5-21-1-2-3-3003", trustee_name="reset_bot", rights=["User-Force-Change-Password"])],
        ),
    ]

    computers = [
        ADComputer(
            # NEGATIVE: DCs legitimately have unconstrained delegation; excluded by rule.
            sam_account_name="DC01$",
            distinguished_name="CN=DC01,OU=Domain Controllers,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-2000",
            is_domain_controller=True,
            trusted_for_delegation=True,
        ),
        ADComputer(
            # POSITIVE: unconstrained delegation on a non-DC server.
            sam_account_name="WEB01$",
            distinguished_name="CN=WEB01,OU=Computers,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-2002",
            trusted_for_delegation=True,
        ),
        ADComputer(
            # NEGATIVE: ordinary workstation, nothing interesting.
            sam_account_name="WKSTN01$",
            distinguished_name="CN=WKSTN01,OU=Computers,DC=lab,DC=local",
            sid="S-1-5-21-1-2-3-2003",
        ),
    ]

    return DomainSnapshot(domain=domain, users=users, groups=groups, computers=computers)


def build_empty_snapshot() -> DomainSnapshot:
    """Edge case: a domain with no objects at all."""
    return DomainSnapshot(
        domain=ADDomain(name="empty.local", distinguished_name="DC=empty,DC=local"),
        users=[], groups=[], computers=[], ous=[],
    )


def build_large_snapshot(user_count: int = 500) -> DomainSnapshot:
    """Synthetic large-ish dataset for performance-sanity tests."""
    domain = ADDomain(name="bigcorp.local", distinguished_name="DC=bigcorp,DC=local")
    group = ADGroup(
        name="All Staff",
        distinguished_name="CN=All Staff,OU=Groups,DC=bigcorp,DC=local",
        sid="S-1-5-21-9-9-9-5000",
    )
    users = []
    for i in range(user_count):
        dn = f"CN=user{i},OU=Users,DC=bigcorp,DC=local"
        users.append(
            ADUser(
                sam_account_name=f"user{i}",
                distinguished_name=dn,
                sid=f"S-1-5-21-9-9-9-{10000 + i}",
                member_of=[group.distinguished_name],
            )
        )
        group.members.append(dn)
    return DomainSnapshot(domain=domain, users=users, groups=[group], computers=[])
