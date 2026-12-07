import networkx as nx
import pytest

from adpathfinder.models import AttackPathHop, Confidence, EdgeType, Severity
from adpathfinder.scoring.risk_engine import score_path


def _hop(source, target, edge_type, confidence=Confidence.CONFIRMED):
    return AttackPathHop(
        source=source, source_name=source, target=target, target_name=target,
        edge_type=edge_type, evidence="test", confidence=confidence,
    )


@pytest.fixture
def graph_with_privileged_target():
    g = nx.DiGraph()
    g.add_node("A", is_privileged=False)
    g.add_node("B", is_privileged=False)
    g.add_node("C", is_privileged=True)
    return g


@pytest.fixture
def graph_with_unprivileged_target():
    g = nx.DiGraph()
    g.add_node("A", is_privileged=False)
    g.add_node("B", is_privileged=False)
    return g


class TestScorePath:
    def test_empty_hops_scores_zero(self, graph_with_privileged_target):
        score, severity = score_path(graph_with_privileged_target, [])
        assert score == 0.0
        assert severity == Severity.INFORMATIONAL

    def test_genericall_to_privileged_target_is_high_severity(self, graph_with_privileged_target):
        hops = [_hop("A", "C", EdgeType.GENERIC_ALL)]
        score, severity = score_path(graph_with_privileged_target, hops)
        # base(20) + GenericAll(30) - 0 hop penalty = 50 -> at least Medium
        assert score >= 40
        assert severity in (Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM)

    def test_memberof_only_to_unprivileged_target_is_low(self, graph_with_unprivileged_target):
        hops = [_hop("A", "B", EdgeType.MEMBER_OF)]
        score, severity = score_path(graph_with_unprivileged_target, hops)
        assert score < 40
        assert severity in (Severity.LOW, Severity.INFORMATIONAL)

    def test_longer_path_scores_lower_than_shorter_equivalent(self, graph_with_privileged_target):
        # Same terminal relationship severity (GenericAll onto the same
        # privileged destination), but the long path adds two extra
        # MemberOf hops. The length penalty must make the longer path
        # score strictly lower, not higher.
        short_hops = [_hop("A", "C", EdgeType.GENERIC_ALL)]
        long_hops = [
            _hop("A", "B", EdgeType.MEMBER_OF),
            _hop("B", "X", EdgeType.MEMBER_OF),
            _hop("X", "C", EdgeType.GENERIC_ALL),
        ]
        graph_with_privileged_target.add_node("X", is_privileged=False)
        short_score, _ = score_path(graph_with_privileged_target, short_hops)
        long_score, _ = score_path(graph_with_privileged_target, long_hops)
        assert long_score < short_score

    def test_possible_confidence_reduces_score(self, graph_with_privileged_target):
        confirmed_hops = [_hop("A", "C", EdgeType.GENERIC_ALL, Confidence.CONFIRMED)]
        possible_hops = [_hop("A", "C", EdgeType.GENERIC_ALL, Confidence.POSSIBLE)]
        confirmed_score, _ = score_path(graph_with_privileged_target, confirmed_hops)
        possible_score, _ = score_path(graph_with_privileged_target, possible_hops)
        assert possible_score < confirmed_score

    def test_score_never_exceeds_100(self, graph_with_privileged_target):
        hops = [_hop("A", "C", EdgeType.GENERIC_ALL), _hop("C", "C", EdgeType.DCSYNC)]
        score, _ = score_path(graph_with_privileged_target, hops)
        assert score <= 100.0

    def test_score_never_negative(self, graph_with_unprivileged_target):
        hops = [_hop("A", "B", EdgeType.CONTAINS, Confidence.POSSIBLE) for _ in range(20)]
        score, _ = score_path(graph_with_unprivileged_target, hops)
        assert score >= 0.0


class TestDirectPrivilegedMembershipWeighting:
    """2026-11 fix: a MemberOf hop landing directly on a privileged
    destination must score as a fully realized compromise (Critical-tier),
    not a flat structural MemberOf=5 weight. Found via the stealth_admin
    (primaryGroupID hidden-admin) end-to-end test, which was scoring as
    'Low' before this fix — materially misleading for a report."""

    def test_direct_membership_into_privileged_group_scores_critical(self, graph_with_privileged_target):
        hops = [_hop("A", "C", EdgeType.MEMBER_OF)]  # C is privileged in this fixture
        score, severity = score_path(graph_with_privileged_target, hops)
        assert severity == Severity.CRITICAL

    def test_membership_into_nonprivileged_group_still_scores_low(self, graph_with_unprivileged_target):
        hops = [_hop("A", "B", EdgeType.MEMBER_OF)]  # B is NOT privileged in this fixture
        score, severity = score_path(graph_with_unprivileged_target, hops)
        assert severity in (Severity.LOW, Severity.INFORMATIONAL)

    def test_direct_membership_outscores_genericall_onto_same_target(self, graph_with_privileged_target):
        # Direct, already-realized membership requires zero further
        # attacker action; GenericAll still requires performing an abuse
        # step. The former should score at least as high.
        membership_score, _ = score_path(graph_with_privileged_target, [_hop("A", "C", EdgeType.MEMBER_OF)])
        genericall_score, _ = score_path(graph_with_privileged_target, [_hop("A", "C", EdgeType.GENERIC_ALL)])
        assert membership_score >= genericall_score


class TestDCSyncWeighting:
    """DCSync is weighted at the same ceiling as direct privileged
    membership — both represent a zero-further-steps, total-compromise
    outcome (full credential dump vs. already-held group membership)."""

    def test_dcsync_onto_domain_root_scores_critical(self, graph_with_privileged_target):
        hops = [_hop("A", "C", EdgeType.DCSYNC)]  # C stands in for the privileged domain root here
        score, severity = score_path(graph_with_privileged_target, hops)
        assert severity == Severity.CRITICAL
