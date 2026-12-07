import yaml
import pytest

from adpathfinder.detectors.acl_detector import ACLDetector
from adpathfinder.detectors.delegation_detector import DelegationDetector
from adpathfinder.detectors.kerberoast_detector import KerberoastDetector
from adpathfinder.detectors.privilege_detector import PrivilegeDetector
from adpathfinder.detectors.service_account_detector import ServiceAccountDetector
from adpathfinder.detectors.registry import run_all_detectors
from adpathfinder.models import Severity

from fixtures.synthetic_domain import build_empty_snapshot, build_synthetic_snapshot


@pytest.fixture(scope="module")
def rules():
    with open("config/detection_rules.yaml") as fh:
        return yaml.safe_load(fh)["rules"]


@pytest.fixture(scope="module")
def snapshot():
    return build_synthetic_snapshot()


def _titles(findings):
    return {f.title for f in findings}


class TestACLDetector:
    def test_detects_genericall_on_domain_admins(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        assert any("GenericAll" in f.title and "Domain Admins" in f.title for f in findings)

    def test_genericall_is_critical(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        match = [f for f in findings if "GenericAll" in f.title]
        assert match and match[0].severity == Severity.CRITICAL

    def test_no_findings_on_empty_domain(self, rules):
        findings = ACLDetector().run(build_empty_snapshot(), rules)
        assert findings == []

    def test_disabled_detector_returns_nothing(self, snapshot, rules):
        disabled_rules = {**rules, "dangerous_acl": {**rules["dangerous_acl"], "enabled": False}}
        assert ACLDetector().run(snapshot, disabled_rules) == []


class TestKerberoastDetector:
    def test_detects_enabled_spn_account(self, snapshot, rules):
        findings = KerberoastDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert any("svc_sql" in t for t in titles)

    def test_ignores_disabled_account_with_spn(self, snapshot, rules):
        findings = KerberoastDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert not any("old_svc" in t for t in titles)

    def test_privileged_kerberoastable_is_critical(self, snapshot, rules):
        findings = KerberoastDetector().run(snapshot, rules)
        match = [f for f in findings if "svc_sql" in f.title]
        assert match and match[0].severity == Severity.CRITICAL

    def test_detects_asrep_roastable(self, snapshot, rules):
        findings = KerberoastDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert any("legacy_svc" in t and "AS-REP" in t for t in titles)

    def test_plain_user_not_flagged(self, snapshot, rules):
        findings = KerberoastDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert not any("jsmith" in t for t in titles)


class TestDelegationDetector:
    def test_detects_unconstrained_on_non_dc(self, snapshot, rules):
        findings = DelegationDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert any("WEB01$" in t for t in titles)

    def test_excludes_domain_controller(self, snapshot, rules):
        findings = DelegationDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert not any("DC01$" in t for t in titles)

    def test_workstation_not_flagged(self, snapshot, rules):
        findings = DelegationDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert not any("WKSTN01$" in t for t in titles)


class TestPrivilegeDetector:
    def test_large_membership_flagged_only_above_threshold(self, snapshot, rules):
        # Domain Admins has 1 member in the fixture -> should NOT fire the
        # large-membership finding (threshold is >5).
        findings = PrivilegeDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert not any("members" in t for t in titles)

    def test_empty_domain_produces_no_findings(self, rules):
        assert PrivilegeDetector().run(build_empty_snapshot(), rules) == []


class TestServiceAccountDetector:
    def test_risky_privileged_service_account_flagged(self, snapshot, rules):
        findings = ServiceAccountDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert any("svc_sql" in t for t in titles)

    def test_plain_user_not_a_service_account(self, snapshot, rules):
        findings = ServiceAccountDetector().run(snapshot, rules)
        titles = _titles(findings)
        assert not any("jsmith" in t for t in titles)


class TestACLDetectorAdditionalRights:
    """Coverage added in the 2026-11 architecture/detection-accuracy
    review: DCSync (now correctly modeled against the domain root),
    Owns (ownership was previously never parsed at all), and
    User-Force-Change-Password (previously parsed but silently dropped
    by every downstream consumer)."""

    def test_dcsync_detected_on_domain_root(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        assert any("DCSync" in f.title and "backup_svc" in f.title for f in findings)

    def test_dcsync_finding_is_critical(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        match = [f for f in findings if "DCSync" in f.title]
        assert match and match[0].severity == Severity.CRITICAL

    def test_owns_detected(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        assert any("Owns" in f.title and "helpdesk_owner" in f.title for f in findings)

    def test_force_change_password_detected(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        assert any(
            "User-Force-Change-Password" in f.title and "exec_assistant" in f.title for f in findings
        )

    def test_force_change_password_is_critical(self, snapshot, rules):
        findings = ACLDetector().run(snapshot, rules)
        match = [f for f in findings if "User-Force-Change-Password" in f.title]
        assert match and match[0].severity == Severity.CRITICAL


class TestHiddenPrimaryGroupMembership:
    """The primaryGroupID-based 'hidden admin' pattern, invisible to any
    tool that reads only memberOf/member."""

    def test_detects_hidden_admin(self, snapshot, rules):
        findings = PrivilegeDetector().run(snapshot, rules)
        assert any("stealth_admin" in f.title and "Domain Admins" in f.title for f in findings)

    def test_hidden_admin_finding_is_critical(self, snapshot, rules):
        findings = PrivilegeDetector().run(snapshot, rules)
        match = [f for f in findings if "stealth_admin" in f.title]
        assert match and match[0].severity == Severity.CRITICAL

    def test_does_not_flag_already_visible_membership(self, snapshot, rules):
        # admin1's primaryGroupID also resolves to Domain Admins, but
        # admin1 IS already an explicit member -- not "hidden".
        findings = PrivilegeDetector().run(snapshot, rules)
        assert not any(f.title.startswith("Hidden") and "admin1" in f.title for f in findings)

    def test_does_not_flag_nonprivileged_primary_group(self, snapshot, rules):
        # normal_user's primaryGroupID resolves to a real, but
        # non-privileged, group -- must never fire.
        findings = PrivilegeDetector().run(snapshot, rules)
        assert not any("normal_user" in f.title for f in findings)


class TestRegistry:
    def test_run_all_detectors_aggregates_and_sorts_by_severity(self, snapshot, rules):
        findings = run_all_detectors(snapshot, rules)
        assert len(findings) > 0
        ranks = [f.severity.rank for f in findings]
        assert ranks == sorted(ranks, reverse=True)

    def test_malformed_rules_do_not_crash(self, snapshot):
        # Missing keys should fall back to enabled defaults, not KeyError.
        assert run_all_detectors(snapshot, {}) is not None
