import pytest

from adpathfinder.graph.builder import build_graph, detect_cycles, privileged_destination_nodes
from adpathfinder.graph.relationships import extract_edges
from adpathfinder.models import EdgeType

from fixtures.synthetic_domain import build_empty_snapshot, build_synthetic_snapshot, build_large_snapshot

DA_DN = "CN=Domain Admins,CN=Users,DC=lab,DC=local"
LOWPRIV_DN = "CN=lowpriv,OU=Users,DC=lab,DC=local"
HELPDESK_DN = "CN=Help Desk,OU=Groups,DC=lab,DC=local"


class TestRelationshipExtraction:
    def test_memberof_edge_extracted(self):
        snapshot = build_synthetic_snapshot()
        edges = extract_edges(snapshot)
        assert any(
            e.source == LOWPRIV_DN and e.target == HELPDESK_DN and e.edge_type == EdgeType.MEMBER_OF
            for e in edges
        )

    def test_genericall_ace_edge_extracted(self):
        snapshot = build_synthetic_snapshot()
        edges = extract_edges(snapshot)
        assert any(
            e.target == DA_DN and e.edge_type == EdgeType.GENERIC_ALL
            for e in edges
        )

    def test_empty_snapshot_has_no_edges(self):
        assert extract_edges(build_empty_snapshot()) == []


class TestGraphBuilder:
    def test_builds_expected_node_count(self):
        snapshot = build_synthetic_snapshot()
        g = build_graph(snapshot)
        expected = len(snapshot.users) + len(snapshot.groups) + len(snapshot.computers)
        assert g.number_of_nodes() >= expected  # may include unresolved delegation-target nodes

    def test_privileged_destination_nodes_includes_domain_admins(self):
        g = build_graph(build_synthetic_snapshot())
        assert DA_DN in privileged_destination_nodes(g)

    def test_privileged_destination_nodes_includes_dc(self):
        g = build_graph(build_synthetic_snapshot())
        dc_dn = "CN=DC01,OU=Domain Controllers,DC=lab,DC=local"
        assert dc_dn in privileged_destination_nodes(g)

    def test_no_cycles_in_synthetic_dataset(self):
        g = build_graph(build_synthetic_snapshot())
        assert detect_cycles(g) == []

    def test_empty_snapshot_builds_empty_graph(self):
        g = build_graph(build_empty_snapshot())
        assert g.number_of_nodes() == 0
        assert g.number_of_edges() == 0

    def test_large_dataset_builds_without_error(self):
        g = build_graph(build_large_snapshot(300))
        assert g.number_of_nodes() >= 301  # 300 users + 1 group
        assert g.number_of_edges() >= 300  # one MemberOf edge per user

    def test_direct_edge_between_lowpriv_and_helpdesk_exists(self):
        g = build_graph(build_synthetic_snapshot())
        assert g.has_edge(LOWPRIV_DN, HELPDESK_DN)

    def test_domain_root_is_always_a_graph_node(self):
        # 2026-11 fix: the domain root (NC head) previously had no graph
        # representation at all, which meant DCSync — granted on the
        # domain object in real AD — could never be modeled against its
        # real target.
        snapshot = build_synthetic_snapshot()
        g = build_graph(snapshot)
        assert snapshot.domain.distinguished_name in g

    def test_domain_root_is_privileged_even_for_an_otherwise_empty_domain(self):
        g = build_graph(build_empty_snapshot())
        assert g.number_of_nodes() == 1
        domain_node = next(iter(g.nodes))
        assert g.nodes[domain_node]["is_privileged"] is True


class TestNewEdgeTypesFrom2026Review:
    """DCSync (domain-root), Owns, ForceChangePassword, and the
    primaryGroupID 'hidden admin' MemberOf edge — none of these existed,
    or worked correctly, before the 2026-11 review."""

    def test_dcsync_edge_targets_domain_root_not_an_arbitrary_group(self):
        snapshot = build_synthetic_snapshot()
        g = build_graph(snapshot)
        assert "backup_svc" in g  # resolved by trustee_name, not left as a bare SID
        edge_data = g.edges["backup_svc", snapshot.domain.distinguished_name]
        edge_types = {r["edge_type"] for r in edge_data["relations"]}
        assert "DCSync" in edge_types

    def test_owns_edge_present(self):
        g = build_graph(build_synthetic_snapshot())
        assert "helpdesk_owner" in g
        dc_group = "CN=Domain Controllers,OU=Domain Controllers,DC=lab,DC=local"
        edge_types = {r["edge_type"] for r in g.edges["helpdesk_owner", dc_group]["relations"]}
        assert "Owns" in edge_types

    def test_force_change_password_edge_present(self):
        g = build_graph(build_synthetic_snapshot())
        assert "reset_bot" in g
        target = "CN=exec_assistant,OU=Users,DC=lab,DC=local"
        edge_types = {r["edge_type"] for r in g.edges["reset_bot", target]["relations"]}
        assert "ForceChangePassword" in edge_types

    def test_hidden_primary_group_edge_present(self):
        g = build_graph(build_synthetic_snapshot())
        stealth_dn = "CN=stealth_admin,OU=Users,DC=lab,DC=local"
        assert g.has_edge(stealth_dn, DA_DN)

    def test_default_privileged_trustee_excluded_from_generated_edges(self):
        # Direct test of the exclusion, not just an absence check against
        # the shared fixture (which doesn't otherwise exercise this path):
        # build a minimal snapshot where "Domain Admins" itself holds an
        # ACE on some object, and confirm no edge is generated from it.
        from adpathfinder.models import ACE, ADDomain, ADGroup, ADUser, DomainSnapshot

        target_user = ADUser(
            sam_account_name="target",
            distinguished_name="CN=target,DC=lab,DC=local",
            sid="S-1-5-21-9-9-9-5000",
            acl=[ACE(trustee_sid="S-1-5-21-1-2-3-512", trustee_name="Domain Admins", rights=["GenericAll"])],
        )
        snapshot = DomainSnapshot(
            domain=ADDomain(name="lab.local", distinguished_name="DC=lab,DC=local"),
            users=[target_user], groups=[], computers=[],
        )
        edges = extract_edges(snapshot)
        assert not any(e.edge_type == EdgeType.GENERIC_ALL for e in edges), (
            "Domain Admins is a default-privileged principal and should be excluded "
            "from generated ACL edges, consistent with acl_detector's findings-level exclusion"
        )
