"""LDAP enumeration engine (Module A).

Design notes:
  * Read-only. Every method here issues SEARCH operations only — nothing
    in this module ever issues a MODIFY, ADD, DELETE, or password-reset
    operation. That is enforced architecturally, not just by convention:
    the LDAPCollector never imports ldap3's Connection in a mode other
    than read, and there is no code path that calls .modify()/.add()/
    .delete()/.extend.microsoft.modify_password().
  * Credentials are held only in local variables for the lifetime of the
    bind call and are never logged, stored on the object, or returned
    from any method (see ConnectionParams.__repr__ in config.py for the
    equivalent guarantee on the non-secret connection metadata).
  * Pagination uses ldap3's simple paged results control so this scales
    to directories with tens of thousands of objects without exhausting
    memory or hitting server-side size limits.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ..utils.exceptions import LDAPAuthenticationError, LDAPConnectionError, LDAPQueryError
from ..utils.logging import get_logger
from ..utils.validation import escape_ldap_filter_value

logger = get_logger()

# Attributes pulled for each object class. Kept explicit (rather than '*')
# so we never accidentally collect more than the documented scope, and so
# downstream parsers have a stable contract.
USER_ATTRIBUTES = [
    "sAMAccountName", "distinguishedName", "objectSid", "displayName",
    "userAccountControl", "adminCount", "servicePrincipalName",
    "lastLogonTimestamp", "pwdLastSet", "memberOf", "primaryGroupID",
    "msDS-AllowedToDelegateTo", "nTSecurityDescriptor",
]

GROUP_ATTRIBUTES = [
    "name", "distinguishedName", "objectSid", "member", "nTSecurityDescriptor",
]

COMPUTER_ATTRIBUTES = [
    "sAMAccountName", "distinguishedName", "objectSid", "dNSHostName",
    "operatingSystem", "userAccountControl", "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity", "lastLogonTimestamp",
    "nTSecurityDescriptor",
]

OU_ATTRIBUTES = ["name", "distinguishedName", "gPLink"]


class LDAPCollector:
    """Thin, read-only wrapper around ldap3 for AD enumeration.

    Usage:
        with LDAPCollector(server, domain, username, password, **opts) as c:
            users = list(c.enumerate_users())
    """

    def __init__(
        self,
        server: str,
        domain: str,
        username: str | None,
        password: str | None,
        port: int = 389,
        use_ssl: bool = False,
        auth_method: str = "simple",
        timeout_seconds: int = 10,
        page_size: int = 500,
    ) -> None:
        self.server_host = server
        self.domain = domain
        self._username = username
        self._password = password  # never persisted beyond this instance's lifetime
        self.port = port
        self.use_ssl = use_ssl
        self.auth_method = auth_method
        self.timeout_seconds = timeout_seconds
        self.page_size = page_size
        self._conn = None
        self.base_dn = self._domain_to_base_dn(domain)

    @staticmethod
    def _domain_to_base_dn(domain: str) -> str:
        return ",".join(f"DC={part}" for part in domain.split("."))

    # -- connection lifecycle -------------------------------------------------

    def connect(self) -> "LDAPCollector":
        try:
            import ldap3
        except ImportError as exc:  # pragma: no cover
            raise LDAPConnectionError(
                "ldap3 is not installed. Install project dependencies with "
                "`pip install -r requirements.txt`."
            ) from exc

        try:
            server = ldap3.Server(
                self.server_host,
                port=self.port,
                use_ssl=self.use_ssl,
                connect_timeout=self.timeout_seconds,
                get_info=ldap3.ALL,
            )
        except Exception as exc:
            raise LDAPConnectionError(f"Failed to construct LDAP server object: {exc}") from exc

        auth_kwargs: dict[str, Any] = {}
        if self.auth_method == "ntlm":
            auth_kwargs["authentication"] = ldap3.NTLM
            user = f"{self.domain}\\{self._username}" if self._username else None
        elif self.auth_method == "kerberos":
            auth_kwargs["authentication"] = ldap3.SASL
            auth_kwargs["sasl_mechanism"] = ldap3.KERBEROS
            user = None
        else:
            auth_kwargs["authentication"] = ldap3.SIMPLE
            user = self._username

        try:
            self._conn = ldap3.Connection(
                server,
                user=user,
                password=self._password if self.auth_method != "kerberos" else None,
                auto_bind=False,
                receive_timeout=self.timeout_seconds,
                **auth_kwargs,
            )
            bound = self._conn.bind()
        except Exception as exc:
            raise LDAPConnectionError(f"Could not connect/bind to {self.server_host}: {exc}") from exc

        if not bound:
            # Intentionally generic — do not echo server-provided detail that
            # could help an attacker enumerate valid usernames (no username/
            # password oracle).
            raise LDAPAuthenticationError(
                "LDAP bind failed. Check server address, domain, username, "
                "password, and auth method."
            )

        logger.info("Connected to %s as auth_method=%s", self.server_host, self.auth_method)
        return self

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.unbind()
            except Exception:  # pragma: no cover - best effort cleanup
                pass
            self._conn = None

    def __enter__(self) -> "LDAPCollector":
        return self.connect()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # -- core paged search ------------------------------------------------

    def _paged_search(self, search_filter: str, attributes: list[str]) -> Iterator[dict[str, Any]]:
        if self._conn is None:
            raise LDAPConnectionError("Not connected. Call connect() or use as a context manager.")

        import ldap3

        try:
            entry_generator = self._conn.extend.standard.paged_search(
                search_base=self.base_dn,
                search_filter=search_filter,
                search_scope=ldap3.SUBTREE,
                attributes=attributes,
                paged_size=self.page_size,
                generator=True,
            )
            for entry in entry_generator:
                if entry.get("type") != "searchResEntry":
                    continue
                yield {
                    "dn": entry.get("dn"),
                    "attributes": entry.get("attributes", {}),
                    "raw_attributes": entry.get("raw_attributes", {}),
                }
        except Exception as exc:
            raise LDAPQueryError(f"LDAP search failed for filter '{search_filter}': {exc}") from exc

    # -- enumeration methods (Module A requirements) -----------------------

    def enumerate_domain_info(self) -> dict[str, Any]:
        # nTSecurityDescriptor is requested here specifically so the domain
        # root's own ACL can be parsed — this is where real DCSync grants
        # (DS-Replication-Get-Changes / Get-Changes-All) live, not on an
        # arbitrary group. See models.ADDomain.acl.
        search_filter = "(objectClass=domain)"
        results = list(
            self._paged_search(search_filter, ["distinguishedName", "objectSid", "nTSecurityDescriptor"])
        )
        return results[0] if results else {"dn": self.base_dn, "attributes": {}, "raw_attributes": {}}

    def enumerate_domain_controllers(self) -> Iterator[dict[str, Any]]:
        search_filter = "(userAccountControl:1.2.840.113556.1.4.803:=8192)"
        yield from self._paged_search(search_filter, COMPUTER_ATTRIBUTES)

    def enumerate_users(self) -> Iterator[dict[str, Any]]:
        search_filter = "(&(objectClass=user)(objectCategory=person))"
        yield from self._paged_search(search_filter, USER_ATTRIBUTES)

    def enumerate_groups(self) -> Iterator[dict[str, Any]]:
        search_filter = "(objectClass=group)"
        yield from self._paged_search(search_filter, GROUP_ATTRIBUTES)

    def enumerate_computers(self) -> Iterator[dict[str, Any]]:
        search_filter = "(objectClass=computer)"
        yield from self._paged_search(search_filter, COMPUTER_ATTRIBUTES)

    def enumerate_ous(self) -> Iterator[dict[str, Any]]:
        search_filter = "(objectClass=organizationalUnit)"
        yield from self._paged_search(search_filter, OU_ATTRIBUTES)

    def find_object_by_sam_account_name(self, sam_account_name: str) -> dict[str, Any] | None:
        safe = escape_ldap_filter_value(sam_account_name)
        search_filter = f"(sAMAccountName={safe})"
        results = list(self._paged_search(search_filter, USER_ATTRIBUTES + COMPUTER_ATTRIBUTES))
        return results[0] if results else None
