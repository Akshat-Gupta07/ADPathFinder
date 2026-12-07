from adpathfinder.parsers.computer_parser import parse_computer_entry
from adpathfinder.parsers.group_parser import parse_group_entry
from adpathfinder.parsers.user_parser import parse_user_entry


class TestUserParser:
    def test_parses_basic_user(self):
        entry = {
            "dn": "CN=bob,OU=Users,DC=lab,DC=local",
            "attributes": {
                "sAMAccountName": "bob",
                "objectSid": "S-1-5-21-1-2-3-1001",
                "userAccountControl": 512,  # NORMAL_ACCOUNT, enabled
                "memberOf": ["CN=Help Desk,OU=Groups,DC=lab,DC=local"],
            },
            "raw_attributes": {},
        }
        user = parse_user_entry(entry)
        assert user.sam_account_name == "bob"
        assert user.enabled is True
        assert user.member_of == ["CN=Help Desk,OU=Groups,DC=lab,DC=local"]

    def test_disabled_account_flag_parsed(self):
        entry = {
            "dn": "CN=bob,OU=Users,DC=lab,DC=local",
            "attributes": {"sAMAccountName": "bob", "objectSid": "S-1", "userAccountControl": 514},  # +ACCOUNTDISABLE
            "raw_attributes": {},
        }
        user = parse_user_entry(entry)
        assert user.enabled is False

    def test_kerberoastable_flag_from_spn(self):
        entry = {
            "dn": "CN=svc,OU=Service,DC=lab,DC=local",
            "attributes": {
                "sAMAccountName": "svc",
                "objectSid": "S-1",
                "userAccountControl": 512,
                "servicePrincipalName": ["HTTP/svc.lab.local"],
            },
            "raw_attributes": {},
        }
        user = parse_user_entry(entry)
        assert user.is_kerberoastable is True

    def test_asrep_flag_parsed(self):
        entry = {
            "dn": "CN=legacy,OU=Service,DC=lab,DC=local",
            "attributes": {
                "sAMAccountName": "legacy",
                "objectSid": "S-1",
                "userAccountControl": 512 | 0x400000,
            },
            "raw_attributes": {},
        }
        user = parse_user_entry(entry)
        assert user.does_not_require_preauth is True

    def test_missing_attributes_do_not_crash(self):
        # Malformed/sparse entry — parser should degrade gracefully rather
        # than raising, per spec section 9 "malformed LDAP attribute tests".
        entry = {"dn": "CN=ghost,DC=lab,DC=local", "attributes": {}, "raw_attributes": {}}
        user = parse_user_entry(entry)
        assert user.sam_account_name == ""
        assert user.service_principal_names == []

    def test_single_value_servicePrincipalName_coerced_to_list(self):
        # Some LDAP libraries return a single string instead of a list
        # when there's exactly one value — parser must normalize this.
        entry = {
            "dn": "CN=svc,DC=lab,DC=local",
            "attributes": {
                "sAMAccountName": "svc", "objectSid": "S-1",
                "servicePrincipalName": "HTTP/svc.lab.local",  # not a list!
            },
            "raw_attributes": {},
        }
        user = parse_user_entry(entry)
        assert user.service_principal_names == ["HTTP/svc.lab.local"]


class TestGroupParser:
    def test_parses_basic_group(self):
        entry = {
            "dn": "CN=Domain Admins,CN=Users,DC=lab,DC=local",
            "attributes": {"name": "Domain Admins", "objectSid": "S-1-5-21-1-2-3-512", "member": ["CN=admin1,DC=lab,DC=local"]},
            "raw_attributes": {},
        }
        group = parse_group_entry(entry)
        assert group.is_privileged is True
        assert group.members == ["CN=admin1,DC=lab,DC=local"]

    def test_non_privileged_group_not_flagged(self):
        entry = {
            "dn": "CN=Marketing,OU=Groups,DC=lab,DC=local",
            "attributes": {"name": "Marketing", "objectSid": "S-1-5-21-1-2-3-9001"},
            "raw_attributes": {},
        }
        group = parse_group_entry(entry)
        assert group.is_privileged is False

    def test_empty_member_list_does_not_crash(self):
        entry = {"dn": "CN=Empty,DC=lab,DC=local", "attributes": {"name": "Empty", "objectSid": "S-1"}, "raw_attributes": {}}
        group = parse_group_entry(entry)
        assert group.members == []


class TestComputerParser:
    def test_parses_basic_computer(self):
        entry = {
            "dn": "CN=WEB01,OU=Computers,DC=lab,DC=local",
            "attributes": {
                "sAMAccountName": "WEB01$", "objectSid": "S-1-5-21-1-2-3-2002",
                "userAccountControl": 4096 | 0x80000,  # WORKSTATION_TRUST_ACCOUNT + TRUSTED_FOR_DELEGATION
            },
            "raw_attributes": {},
        }
        comp = parse_computer_entry(entry)
        assert comp.trusted_for_delegation is True

    def test_missing_dns_hostname_is_none(self):
        entry = {
            "dn": "CN=WEB01,OU=Computers,DC=lab,DC=local",
            "attributes": {"sAMAccountName": "WEB01$", "objectSid": "S-1"},
            "raw_attributes": {},
        }
        comp = parse_computer_entry(entry)
        assert comp.dns_hostname is None
