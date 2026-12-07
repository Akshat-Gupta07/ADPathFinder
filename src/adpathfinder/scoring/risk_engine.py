"""Risk Scoring Engine (Module E).

This is a transparent, documented heuristic — explicitly NOT a CVSS
score (CVSS scores specific vulnerabilities with a standardized,
published formula; this scores a *derived attack path*, which CVSS
has no notion of). See docs/risk_scoring.md for the full writeup.

Score = ( base_destination_privilege_weight
          + max(per_hop_relationship_severity)            # the single most dangerous hop drives the score
          + 0.3 * sum(other_hop_relationship_severities)   # corroborating hops add a modest amount
          - path_length_penalty_per_additional_hop )
        * confidence_multiplier

Clamped to [0, 100]. Bucketed into Severity via SEVERITY_THRESHOLDS.

Using max() rather than sum() for the primary term is deliberate: a
4-hop path whose only privileged relationship is a single GenericAll
should not out-score a direct 1-hop GenericAll just because it also
passed through three ordinary group memberships along the way — more
hops means more preconditions have to hold simultaneously, which is a
real cost, not a bonus. The length penalty encodes that cost
explicitly rather than relying on it to accidentally fall out of a
flat sum.
"""
from __future__ import annotations

from ..models import AttackPathHop, Confidence, EdgeType, Severity

RELATIONSHIP_SEVERITY_WEIGHT = {
    EdgeType.GENERIC_ALL: 30,
    # DCSync is weighted at the same ceiling as direct privileged
    # membership (DIRECT_PRIVILEGED_MEMBERSHIP_WEIGHT below), not the same
    # tier as GenericAll: it yields an immediate, domain-wide credential
    # dump (every account's hash, including krbtgt — enabling a golden
    # ticket) in a single action against the domain root, which is a
    # categorically larger blast radius than taking over one object via
    # GenericAll. Re-weighted during the 2026-11 review after fixing the
    # domain-root modeling gap that let DCSync be scored against an
    # arbitrary (non-privileged) object instead of the actual domain NC
    # head it is granted on in real AD.
    EdgeType.DCSYNC: 65,
    EdgeType.FORCE_CHANGE_PASSWORD: 30,  # immediate account takeover, no cracking required
    EdgeType.GENERIC_WRITE: 22,
    EdgeType.WRITE_DACL: 22,
    EdgeType.WRITE_OWNER: 20,
    EdgeType.OWNS: 20,
    EdgeType.ADMIN_TO: 25,
    EdgeType.ALLOWED_TO_ACT_ON_BEHALF_OF: 20,
    EdgeType.ALLOWED_TO_DELEGATE: 15,
    EdgeType.MEMBER_OF: 5,
    EdgeType.CONTAINS: 2,
    EdgeType.HAS_SESSION: 15,
}

CONFIDENCE_MULTIPLIER = {
    Confidence.CONFIRMED: 1.0,
    Confidence.LIKELY: 0.8,
    Confidence.POSSIBLE: 0.6,
}

# Longer paths require more prerequisite conditions to hold simultaneously,
# so they are modestly discounted relative to a direct hop of equal
# relationship severity.
PATH_LENGTH_PENALTY_PER_HOP = 3

DESTINATION_PRIVILEGE_BASE = 20  # baseline score for reaching any privileged node at all

# A MemberOf hop whose OWN target is itself privileged is not an
# intermediate structural stepping stone — it is a fully realized,
# zero-further-steps compromise (the source already holds that group's
# privileges, however the membership was established — including via
# primaryGroupID, which is invisible to naive memberOf/member-only
# tooling). It is scored higher than even GenericAll, since GenericAll
# still requires the attacker to actually perform an abuse step, whereas
# direct privileged membership already IS the privilege. Found during the
# 2026-11 review: this case was previously scored as a flat MemberOf=5,
# which put an already-realized Domain Admin compromise at "Low" severity
# — a materially misleading result for a report to hand to a client.
DIRECT_PRIVILEGED_MEMBERSHIP_WEIGHT = 65  # combined with the 20-point destination base, reaches the
                                           # Critical threshold (85) on its own for a direct 1-hop case —
                                           # deliberately: there is no more severe outcome than "already is"

SEVERITY_THRESHOLDS = [
    (85, Severity.CRITICAL),
    (65, Severity.HIGH),
    (40, Severity.MEDIUM),
    (15, Severity.LOW),
    (0, Severity.INFORMATIONAL),
]


def _bucket(score: float) -> Severity:
    for threshold, severity in SEVERITY_THRESHOLDS:
        if score >= threshold:
            return severity
    return Severity.INFORMATIONAL


def _hop_weight(graph, hop: AttackPathHop) -> int:
    if hop.edge_type == EdgeType.MEMBER_OF:
        target_data = graph.nodes.get(hop.target, {})
        if target_data.get("is_privileged") or target_data.get("is_domain_controller"):
            return DIRECT_PRIVILEGED_MEMBERSHIP_WEIGHT
    return RELATIONSHIP_SEVERITY_WEIGHT.get(hop.edge_type, 5)


def score_path(graph, hops: list[AttackPathHop]) -> tuple[float, Severity]:
    if not hops:
        return 0.0, Severity.INFORMATIONAL

    destination = hops[-1].target
    dest_data = graph.nodes.get(destination, {})
    is_privileged_dest = bool(dest_data.get("is_privileged") or dest_data.get("is_domain_controller"))

    base = DESTINATION_PRIVILEGE_BASE if is_privileged_dest else 0.0
    min_confidence = Confidence.CONFIRMED

    hop_weights = []
    for hop in hops:
        hop_weights.append(_hop_weight(graph, hop))
        if CONFIDENCE_MULTIPLIER[hop.confidence] < CONFIDENCE_MULTIPLIER[min_confidence]:
            min_confidence = hop.confidence

    primary = max(hop_weights)
    corroborating = sum(hop_weights) - primary  # every hop weight except the one counted as primary

    score = base + primary + 0.3 * corroborating
    score -= PATH_LENGTH_PENALTY_PER_HOP * max(0, len(hops) - 1)
    score *= CONFIDENCE_MULTIPLIER[min_confidence]
    score = max(0.0, min(100.0, score))

    return round(score, 1), _bucket(score)
