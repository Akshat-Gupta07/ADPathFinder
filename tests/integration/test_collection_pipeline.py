"""Integration test for the collection pipeline (Module A -> parsers ->
DomainSnapshot), using a mocked LDAPCollector instead of a live/lab
directory.

This is deliberately scoped at the domain_collector boundary: it
replaces LDAPCollector entirely with an in-memory fake that returns
the same raw dict shape the real one does (see ldap_collector.py's
_paged_search yield shape), so this test exercises the *real*
orchestration and parsing code without needing ldap3, a network, or a
lab domain controller available. A separate, environment-gated test
(test_live_lab, skipped by default) covers the real LDAP path against
an actual isolated lab, per spec section 9's "integration tests
against a dedicated lab" requirement.
"""
from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest

from adpathfinder.models import DomainSnapshot


MOCK_DOMAIN_INFO = {
    "dn": "DC=lab,DC=local",
    "attributes": {"objectSid": "S-1-5-21-1-2-3"},
    # No nTSecurityDescriptor bytes in this mock -- domain_collector must
    # handle that absence gracefully (empty ACL on the domain object),
    # since real impacket parsing isn't exercised by this mocked-LDAP test
    # at all (see docs/limitations.md on the live-lab test gap).
    "raw_attributes": {},
}

MOCK_DC_ENTRIES = [
    {
        "dn": "CN=DC01,OU=Domain Controllers,DC=lab,DC=local",
        "attributes": {"sAMAccountName": "DC01$", "objectSid": "S-1-5-21-1-2-3-2000", "userAccountControl": 8192 | 532480},
        "raw_attributes": {},
    }
]

MOCK_USER_ENTRIES = [
    {
        "dn": "CN=admin1,CN=Users,DC=lab,DC=local",
        "attributes": {
            "sAMAccountName": "admin1", "objectSid": "S-1-5-21-1-2-3-1000",
            "userAccountControl": 512, "adminCount": 1,
            "memberOf": ["CN=Domain Admins,CN=Users,DC=lab,DC=local"],
        },
        "raw_attributes": {},
    },
    {
        "dn": "CN=svc_sql,OU=Service,DC=lab,DC=local",
        "attributes": {
            "sAMAccountName": "svc_sql", "objectSid": "S-1-5-21-1-2-3-1002",
            "userAccountControl": 512, "servicePrincipalName": ["MSSQLSvc/sql01.lab.local:1433"],
        },
        "raw_attributes": {},
    },
    # Malformed entry: missing sAMAccountName entirely -- the collector
    # should log a note and continue rather than aborting the whole run.
    {"dn": "CN=broken,DC=lab,DC=local", "attributes": None, "raw_attributes": {}},
]

MOCK_GROUP_ENTRIES = [
    {
        "dn": "CN=Domain Admins,CN=Users,DC=lab,DC=local",
        "attributes": {"name": "Domain Admins", "objectSid": "S-1-5-21-1-2-3-512", "member": ["CN=admin1,CN=Users,DC=lab,DC=local"]},
        "raw_attributes": {},
    }
]

MOCK_COMPUTER_ENTRIES = MOCK_DC_ENTRIES + [
    {
        "dn": "CN=WEB01,OU=Computers,DC=lab,DC=local",
        "attributes": {"sAMAccountName": "WEB01$", "objectSid": "S-1-5-21-1-2-3-2002", "userAccountControl": 4096 | 0x80000},
        "raw_attributes": {},
    }
]

MOCK_OU_ENTRIES = [
    {"dn": "OU=Users,DC=lab,DC=local", "attributes": {"name": "Users", "gPLink": None}},
]


def _make_fake_collector():
    fake = MagicMock()
    fake.base_dn = "DC=lab,DC=local"
    fake.enumerate_domain_info.return_value = MOCK_DOMAIN_INFO
    fake.enumerate_domain_controllers.return_value = iter(MOCK_DC_ENTRIES)
    fake.enumerate_users.return_value = iter(MOCK_USER_ENTRIES)
    fake.enumerate_groups.return_value = iter(MOCK_GROUP_ENTRIES)
    fake.enumerate_computers.return_value = iter(MOCK_COMPUTER_ENTRIES)
    fake.enumerate_ous.return_value = iter(MOCK_OU_ENTRIES)
    fake.__enter__.return_value = fake
    fake.__exit__.return_value = False
    return fake


class TestCollectDomainSnapshotWithMockedLDAP:
    def test_produces_valid_domain_snapshot(self):
        from adpathfinder.collectors import domain_collector

        fake_collector = _make_fake_collector()
        with patch.object(domain_collector, "LDAPCollector", return_value=fake_collector):
            snapshot = domain_collector.collect_domain_snapshot(
                server="192.168.56.10", domain="lab.local", username="auditor", password="not-a-real-password",
            )

        assert isinstance(snapshot, DomainSnapshot)
        assert snapshot.domain.name == "lab.local"
        assert len(snapshot.users) == 2  # the malformed 3rd entry is skipped, not crashed on
        assert len(snapshot.groups) == 1
        assert len(snapshot.computers) == 2

    def test_domain_controller_flag_set_correctly(self):
        from adpathfinder.collectors import domain_collector

        fake_collector = _make_fake_collector()
        with patch.object(domain_collector, "LDAPCollector", return_value=fake_collector):
            snapshot = domain_collector.collect_domain_snapshot(
                server="192.168.56.10", domain="lab.local", username="auditor", password="x",
            )

        dc = next(c for c in snapshot.computers if c.sam_account_name == "DC01$")
        web = next(c for c in snapshot.computers if c.sam_account_name == "WEB01$")
        assert dc.is_domain_controller is True
        assert web.is_domain_controller is False

    def test_malformed_entry_recorded_as_collection_note(self):
        from adpathfinder.collectors import domain_collector

        fake_collector = _make_fake_collector()
        with patch.object(domain_collector, "LDAPCollector", return_value=fake_collector):
            snapshot = domain_collector.collect_domain_snapshot(
                server="192.168.56.10", domain="lab.local", username="auditor", password="x",
            )
        assert len(snapshot.collection_notes) >= 1

    def test_snapshot_round_trips_through_json(self):
        from adpathfinder.collectors import domain_collector

        fake_collector = _make_fake_collector()
        with patch.object(domain_collector, "LDAPCollector", return_value=fake_collector):
            snapshot = domain_collector.collect_domain_snapshot(
                server="192.168.56.10", domain="lab.local", username="auditor", password="x",
            )
        raw = snapshot.model_dump_json()
        restored = DomainSnapshot.model_validate_json(raw)
        assert restored.domain.name == snapshot.domain.name
        assert len(restored.users) == len(snapshot.users)

    def test_domain_acl_defaults_to_empty_without_security_descriptor_bytes(self):
        # Exercises the new ADDomain.acl field (2026-11 review) end-to-end
        # through the orchestration layer without needing impacket itself.
        from adpathfinder.collectors import domain_collector

        fake_collector = _make_fake_collector()
        with patch.object(domain_collector, "LDAPCollector", return_value=fake_collector):
            snapshot = domain_collector.collect_domain_snapshot(
                server="192.168.56.10", domain="lab.local", username="auditor", password="x",
            )
        assert snapshot.domain.acl == []

    def test_password_is_never_logged_or_stored_on_snapshot(self):
        from adpathfinder.collectors import domain_collector

        fake_collector = _make_fake_collector()
        secret = "S3cr3t-Should-Never-Appear"
        with patch.object(domain_collector, "LDAPCollector", return_value=fake_collector):
            snapshot = domain_collector.collect_domain_snapshot(
                server="192.168.56.10", domain="lab.local", username="auditor", password=secret,
            )
        dumped = snapshot.model_dump_json()
        assert secret not in dumped


@pytest.mark.skipif(
    not os.environ.get("ADPATHFINDER_LIVE_LAB_SERVER"),
    reason="Set ADPATHFINDER_LIVE_LAB_SERVER (and related env vars) to run against a real, "
           "authorized, isolated AD lab. Skipped by default so the suite never touches a "
           "real directory unless the operator explicitly opts in.",
)
class TestLiveLabIntegration:
    """Real end-to-end test against an authorized lab domain controller.
    See docs/limitations.md and scripts/setup_lab.md for how to stand
    one up safely before enabling this."""

    def test_collect_against_live_lab(self):
        from adpathfinder.collectors.domain_collector import collect_domain_snapshot

        snapshot = collect_domain_snapshot(
            server=os.environ["ADPATHFINDER_LIVE_LAB_SERVER"],
            domain=os.environ["ADPATHFINDER_LIVE_LAB_DOMAIN"],
            username=os.environ["ADPATHFINDER_LIVE_LAB_USERNAME"],
            password=os.environ["ADPATHFINDER_LIVE_LAB_PASSWORD"],
        )
        assert len(snapshot.users) > 0
