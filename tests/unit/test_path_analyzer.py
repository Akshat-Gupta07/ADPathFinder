import pytest

from adpathfinder.graph.builder import build_graph, privileged_destination_nodes
from adpathfinder.graph.path_analyzer import (
    all_paths,
    reachable_privileged_targets,
    shortest_path,
    single_points_of_escalation,
)
from adpathfinder.models import Confidence, EdgeType, Severity
from adpathfinder.utils.exceptions import PathAnalysisError

from fixtures.synthetic_domain import build_synthetic_snapshot

DA_DN = "CN=Domain Admins,CN=Users,DC=lab,DC=local"
LOWPRIV_DN = "CN=lowpriv,OU=Users,DC=lab,DC=local"
LEGACY_SVC_DN = "CN=legacy_svc,OU=Service,DC=lab,DC=local"
JSMITH_DN = "CN=jsmith,OU=Users,DC=lab,DC=local"


@pytest.fixture(scope="module")
def graph():
    return build_graph(build_synthetic_snapshot())


class TestShortestPath:
    def test_finds_known_escalation_path(self, graph):
        path = shortest_path(graph, LOWPRIV_DN, DA_DN)
        assert path is not None
        assert path.length == 2
        assert path.hops[0].edge_type == EdgeType.MEMBER_OF
        assert path.hops[1].edge_type == EdgeType.GENERIC_ALL

    def test_all_hops_confirmed_confidence(self, graph):
        path = shortest_path(graph, LOWPRIV_DN, DA_DN)
        assert all(h.confidence == Confidence.CONFIRMED for h in path.hops)

    def test_returns_none_for_isolated_node(self, graph):
        # legacy_svc has no group memberships and no ACL relationships —
        # there must be no path to Domain Admins.
        path = shortest_path(graph, LEGACY_SVC_DN, DA_DN)
        assert path is None

    def test_raises_for_unknown_source(self, graph):
        with pytest.raises(PathAnalysisError):
            shortest_path(graph, "CN=does-not-exist,DC=lab,DC=local", DA_DN)

    def test_raises_for_unknown_target(self, graph):
        with pytest.raises(PathAnalysisError):
            shortest_path(graph, LOWPRIV_DN, "CN=does-not-exist,DC=lab,DC=local")

    def test_plain_user_with_no_dangerous_ace_has_no_path_to_da(self, graph):
        # jsmith is only a member of Marketing, which has no ACL over
        # anything privileged.
        path = shortest_path(graph, JSMITH_DN, DA_DN)
        assert path is None


class TestAllPaths:
    def test_returns_at_least_the_known_path(self, graph):
        paths = all_paths(graph, LOWPRIV_DN, DA_DN, max_length=8, max_paths=15)
        assert len(paths) >= 1
        assert any(p.length == 2 for p in paths)

    def test_results_sorted_by_risk_score_descending(self, graph):
        paths = all_paths(graph, LOWPRIV_DN, DA_DN)
        scores = [p.risk_score for p in paths]
        assert scores == sorted(scores, reverse=True)

    def test_respects_max_paths_cap(self, graph):
        paths = all_paths(graph, LOWPRIV_DN, DA_DN, max_paths=1)
        assert len(paths) <= 1


class TestReachablePrivilegedTargets:
    def test_lowpriv_can_reach_domain_admins(self, graph):
        priv_nodes = privileged_destination_nodes(graph)
        reachable = reachable_privileged_targets(graph, LOWPRIV_DN, priv_nodes)
        assert any(p.destination == DA_DN for p in reachable)

    def test_legacy_svc_reaches_nothing(self, graph):
        priv_nodes = privileged_destination_nodes(graph)
        reachable = reachable_privileged_targets(graph, LEGACY_SVC_DN, priv_nodes)
        assert reachable == []


class TestSinglePointsOfEscalation:
    def test_returns_a_list_without_error(self, graph):
        priv_nodes = privileged_destination_nodes(graph)
        choke_points = single_points_of_escalation(graph, priv_nodes)
        assert isinstance(choke_points, list)


class TestDirectPrivilegedMembershipClassification:
    """2026-11 review fix: a path whose final hop is direct MemberOf
    membership into a privileged group is a CONFIRMED, already-realized
    compromise — not a merely-structural/informational path. The
    original version of this module treated every MemberOf hop as
    structural regardless of destination, which wrongly downgraded the
    primaryGroupID 'hidden admin' case (and any other direct-membership
    case) to Informational severity."""

    STEALTH_ADMIN_DN = "CN=stealth_admin,OU=Users,DC=lab,DC=local"

    def test_direct_membership_into_privileged_group_is_not_informational(self, graph):
        path = shortest_path(graph, self.STEALTH_ADMIN_DN, DA_DN)
        assert path is not None
        assert path.length == 1
        assert path.hops[0].edge_type == EdgeType.MEMBER_OF
        assert path.severity != Severity.INFORMATIONAL

    def test_direct_membership_into_privileged_group_scores_critical(self, graph):
        path = shortest_path(graph, self.STEALTH_ADMIN_DN, DA_DN)
        assert path.severity == Severity.CRITICAL

    def test_explanation_names_it_as_already_realized(self, graph):
        path = shortest_path(graph, self.STEALTH_ADMIN_DN, DA_DN)
        assert "already realized" in path.explanation or "full compromise" in path.explanation

    def test_memberof_into_nonprivileged_group_still_informational(self, graph):
        # Contrast case: lowpriv -> Help Desk is also a single MemberOf
        # hop, but Help Desk is NOT privileged, so this must still be
        # classified as merely structural if taken in isolation.
        helpdesk_dn = "CN=Help Desk,OU=Groups,DC=lab,DC=local"
        path = shortest_path(graph, LOWPRIV_DN, helpdesk_dn)
        assert path is not None
        assert path.severity == Severity.INFORMATIONAL
