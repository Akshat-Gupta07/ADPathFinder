import pytest

from adpathfinder.utils.exceptions import ScopeViolationError
from adpathfinder.utils.validation import (
    enforce_scope,
    escape_ldap_filter_value,
    normalize_domain,
    validate_ldap_identifier,
)


class TestEnforceScope:
    def test_no_authorized_domain_configured_is_permissive(self):
        enforce_scope("anything.local", None)  # should not raise

    def test_exact_domain_match_allowed(self):
        enforce_scope("lab.local", "lab.local")

    def test_case_insensitive_match_allowed(self):
        enforce_scope("LAB.LOCAL", "lab.local")

    def test_subdomain_of_authorized_domain_allowed(self):
        enforce_scope("corp.lab.local", "lab.local")

    def test_out_of_scope_domain_raises(self):
        with pytest.raises(ScopeViolationError):
            enforce_scope("prod.external.com", "lab.local")

    def test_out_of_scope_domain_with_force_does_not_raise(self):
        enforce_scope("prod.external.com", "lab.local", force=True)

    def test_unrelated_domain_sharing_a_suffix_is_not_a_subdomain(self):
        # "evillab.local" is NOT a subdomain of "lab.local" even though it
        # ends with the same characters — this guards against a naive
        # string .endswith("lab.local") check without the leading dot.
        with pytest.raises(ScopeViolationError):
            enforce_scope("evillab.local", "lab.local")


class TestEscapeLdapFilterValue:
    def test_escapes_wildcard(self):
        assert escape_ldap_filter_value("a*b") == r"a\2ab"

    def test_escapes_parens(self):
        assert escape_ldap_filter_value("(admin)") == r"\28admin\29"

    def test_plain_value_unchanged(self):
        assert escape_ldap_filter_value("jsmith") == "jsmith"


class TestValidateLdapIdentifier:
    def test_rejects_empty_string(self):
        with pytest.raises(ValueError):
            validate_ldap_identifier("")

    def test_rejects_parens_injection_attempt(self):
        with pytest.raises(ValueError):
            validate_ldap_identifier("admin)(uid=*")

    def test_allows_normal_username(self):
        assert validate_ldap_identifier("jsmith") == "jsmith"
