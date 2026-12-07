"""Extracts validated relationship edges from a DomainSnapshot.

Every edge produced here traces back to a specific, confirmed directory
attribute — memberOf, a parsed ACE, a delegation attribute, or (new in
the 2026-11 review) primaryGroupID. There is no "assume admin because..."
inference in this module; speculative reachability is strictly a job for
path_analyzer.py, and even there it is clearly labeled as a hypothesis,
not a fact (spec Module C/D requirement to distinguish confirmed
relationships from hypothetical attack paths).

2026-11 architecture review — changes made:

1. **Primary group membership edge (new).** AD has two independent
   membership mechanisms: the `member`/`memberOf` attribute pair (what
   this module already covered), and an object's `primaryGroupID`, which
   is a RID referencing a group WITHOUT that group's own `member`
   attribute ever listing the object. A classic, easy-to-miss privilege-
   escalation technique sets a low-privileged user's primaryGroupID to
   512 (Domain Admins) — the user becomes a Domain Admin, but naive
   tooling that only reads `memberOf`/`member` sees nothing. This module
   now resolves `primaryGroupID` against each group's RID (the last
   segment of its SID) and emits the same MemberOf edge type for it,
   with evidence that calls out when it's NOT corroborated by the
   group's own `member` list (the "hidden" case).

2. **Consistent default-principal exclusion.** `acl_detector.py`
   excludes default-privileged trustees (SYSTEM, Administrators, Domain/
   Enterprise Admins) from ACL *findings* to reduce noise, but the graph
   previously did not apply the same exclusion — meaning the interactive
   graph and path-analysis code saw edges sourced FROM already-privileged
   principals that the findings report correctly suppressed. Harmless for
   path correctness (a low-priv source can't reach through an edge whose
   source it can't reach), but it clutters the graph and inflates
   "single points of escalation" with nodes that were never attacker-
   relevant. Now filtered identically to acl_detector.

3. **New right -> edge mappings.** `Owns` (object ownership, now parsed
   by permissions_collector) and `User-Force-Change-Password` (one of the
   most directly exploitable AD primitives — reset a target's password
   with no further steps) were being silently dropped by this module
   even after permissions_collector started surfacing them, because
   ACL_RIGHT_TO_EDGE had no entry for either. Both are now mapped.
"""
from __future__ import annotations

from ..models import Confidence, DomainSnapshot, EdgeType, GraphEdgeEvidence

# Rights that map directly onto a specific edge type in the graph.
ACL_RIGHT_TO_EDGE = {
    "GenericAll": EdgeType.GENERIC_ALL,
    "GenericWrite": EdgeType.GENERIC_WRITE,
    "WriteDacl": EdgeType.WRITE_DACL,
    "WriteOwner": EdgeType.WRITE_OWNER,
    "Owns": EdgeType.OWNS,
    "User-Force-Change-Password": EdgeType.FORCE_CHANGE_PASSWORD,
}

# Kept identical to acl_detector.DEFAULT_PRIVILEGED_PRINCIPALS so the
# graph and the findings report agree on what counts as noise. Duplicated
# rather than imported to avoid a detectors<->graph layering dependency
# (both modules depend only on `models`, by design — see
# docs/architecture.md's module-boundary table).
DEFAULT_PRIVILEGED_PRINCIPALS = {
    "domain admins", "enterprise admins", "administrators", "system",
    "s-1-5-18", "s-1-5-32-544",
}


def _rid_from_sid(sid: str) -> int | None:
    if not sid:
        return None
    try:
        return int(sid.rsplit("-", 1)[-1])
    except (ValueError, IndexError):
        return None


def extract_edges(snapshot: DomainSnapshot) -> list[GraphEdgeEvidence]:
    edges: list[GraphEdgeEvidence] = []

    sid_to_dn: dict[str, str] = {}
    for u in snapshot.users:
        sid_to_dn[u.sid] = u.distinguished_name
    for g in snapshot.groups:
        sid_to_dn[g.sid] = g.distinguished_name
    for c in snapshot.computers:
        sid_to_dn[c.sid] = c.distinguished_name

    # --- MemberOf edges (user/computer -> group), via memberOf ------------
    for user in snapshot.users:
        for group_dn in user.member_of:
            edges.append(
                GraphEdgeEvidence(
                    source=user.distinguished_name,
                    target=group_dn,
                    edge_type=EdgeType.MEMBER_OF,
                    evidence=f"{user.sam_account_name}.memberOf includes {group_dn}",
                    confidence=Confidence.CONFIRMED,
                )
            )

    # --- MemberOf edges via primaryGroupID (the "hidden admin" case) ------
    rid_to_group = {}
    for g in snapshot.groups:
        rid = _rid_from_sid(g.sid)
        if rid is not None:
            rid_to_group[rid] = g

    for principal in list(snapshot.users) + list(snapshot.computers):
        primary_group_id = getattr(principal, "primary_group_id", None)
        if primary_group_id is None:
            continue
        group = rid_to_group.get(primary_group_id)
        if group is None:
            continue
        is_corroborated = principal.distinguished_name in group.members
        evidence = f"{getattr(principal, 'sam_account_name', principal.distinguished_name)}.primaryGroupID={primary_group_id} resolves to '{group.name}' (RID match on {group.sid})"
        if not is_corroborated:
            evidence += (
                " — NOT reflected in the group's own 'member' attribute; this membership is "
                "invisible to any tool that only reads memberOf/member."
            )
        edges.append(
            GraphEdgeEvidence(
                source=principal.distinguished_name,
                target=group.distinguished_name,
                edge_type=EdgeType.MEMBER_OF,
                evidence=evidence,
                confidence=Confidence.CONFIRMED,
            )
        )

    # Groups can also be members of groups (nested groups) — derive from
    # group.members when the member DN matches another group's DN.
    group_dns = {g.distinguished_name for g in snapshot.groups}
    for group in snapshot.groups:
        for member_dn in group.members:
            if member_dn in group_dns and member_dn != group.distinguished_name:
                edges.append(
                    GraphEdgeEvidence(
                        source=member_dn,
                        target=group.distinguished_name,
                        edge_type=EdgeType.MEMBER_OF,
                        evidence=f"{group.distinguished_name}.member includes nested group {member_dn}",
                        confidence=Confidence.CONFIRMED,
                    )
                )

    # --- ACL edges (trustee -> object) --------------------------------------
    # Includes the domain root itself — see models.ADDomain.acl and
    # graph/builder.py's note on why the domain node is always privileged.
    all_objects = list(snapshot.users) + list(snapshot.groups) + list(snapshot.computers) + [snapshot.domain]
    for obj in all_objects:
        for ace in obj.acl:
            trustee_key = (ace.trustee_name or ace.trustee_sid or "").strip().lower()
            if trustee_key in DEFAULT_PRIVILEGED_PRINCIPALS:
                continue

            # Prefer a resolved DN; failing that, prefer the human-readable
            # trustee_name over the bare SID as the graph node's identity,
            # so the interactive graph and path output show "backup_svc"
            # rather than an opaque "S-1-5-21-...-3001" string when the
            # trustee couldn't be matched to a collected object (e.g. a
            # cross-domain or deleted-but-still-referenced principal).
            trustee_ref = sid_to_dn.get(ace.trustee_sid) or ace.trustee_name or ace.trustee_sid

            # DCSync requires BOTH replication rights held TOGETHER by the
            # same trustee. permissions_collector already aggregates a
            # trustee's rights across all of their underlying ACEs on this
            # object before we ever see them here, so checking within
            # ace.rights (one entry per trustee per object) is correct —
            # see permissions_collector.py's module docstring.
            rights_set = set(ace.rights)
            has_dcsync = {"DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"} <= rights_set

            for right in ace.rights:
                edge_type = ACL_RIGHT_TO_EDGE.get(right)
                if edge_type is None:
                    continue
                edges.append(
                    GraphEdgeEvidence(
                        source=trustee_ref,
                        target=obj.distinguished_name,
                        edge_type=edge_type,
                        evidence=f"ACE on {obj.distinguished_name} grants {right} to {ace.trustee_name or ace.trustee_sid}",
                        confidence=Confidence.CONFIRMED,
                    )
                )

            if has_dcsync:
                edges.append(
                    GraphEdgeEvidence(
                        source=trustee_ref,
                        target=obj.distinguished_name,
                        edge_type=EdgeType.DCSYNC,
                        evidence=f"Trustee {ace.trustee_name or ace.trustee_sid} holds both DS-Replication-Get-Changes and Get-Changes-All",
                        confidence=Confidence.CONFIRMED,
                    )
                )

    # --- Delegation edges ----------------------------------------------------
    for obj in list(snapshot.users) + list(snapshot.computers):
        targets = getattr(obj, "msds_allowed_to_delegate_to", [])
        for target_spn in targets:
            edges.append(
                GraphEdgeEvidence(
                    source=obj.distinguished_name,
                    target=target_spn,  # SPN, not a DN — resolved at graph build time if possible
                    edge_type=EdgeType.ALLOWED_TO_DELEGATE,
                    evidence=f"msDS-AllowedToDelegateTo includes {target_spn}",
                    confidence=Confidence.CONFIRMED,
                )
            )

    for comp in snapshot.computers:
        for delegator_ref in comp.msds_allowed_to_act_on_behalf_of_other_identity:
            edges.append(
                GraphEdgeEvidence(
                    source=delegator_ref,
                    target=comp.distinguished_name,
                    edge_type=EdgeType.ALLOWED_TO_ACT_ON_BEHALF_OF,
                    evidence=f"{comp.distinguished_name}.msDS-AllowedToActOnBehalfOfOtherIdentity includes {delegator_ref}",
                    confidence=Confidence.CONFIRMED,
                )
            )

    return edges
