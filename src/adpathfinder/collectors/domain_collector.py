"""Orchestrates the LDAP collector + parsers into a complete DomainSnapshot.

This is what the `adpathfinder collect` CLI command calls. It is the only
place that ties "talk to LDAP" together with "turn raw entries into
Pydantic models" — kept separate from both so each half stays unit
testable (LDAPCollector against a mock server; parsers against raw dict
fixtures with no network at all).
"""
from __future__ import annotations

from ..models import ADComputer, ADDomain, ADOrganizationalUnit, DomainSnapshot
from ..parsers.computer_parser import parse_computer_entry
from ..parsers.group_parser import parse_group_entry
from ..parsers.user_parser import parse_user_entry
from ..utils.logging import get_logger
from .ldap_collector import LDAPCollector
from .permissions_collector import parse_security_descriptor

logger = get_logger()


def collect_domain_snapshot(
    server: str,
    domain: str,
    username: str | None,
    password: str | None,
    port: int = 389,
    use_ssl: bool = False,
    auth_method: str = "simple",
    timeout_seconds: int = 10,
    page_size: int = 500,
) -> DomainSnapshot:
    notes: list[str] = []

    with LDAPCollector(
        server=server,
        domain=domain,
        username=username,
        password=password,
        port=port,
        use_ssl=use_ssl,
        auth_method=auth_method,
        timeout_seconds=timeout_seconds,
        page_size=page_size,
    ) as collector:
        domain_info = collector.enumerate_domain_info()
        dc_entries = list(collector.enumerate_domain_controllers())
        dc_dns = {e["dn"] for e in dc_entries}

        logger.info("Enumerating users...")
        users = []
        for entry in collector.enumerate_users():
            try:
                users.append(parse_user_entry(entry))
            except Exception as exc:
                notes.append(f"Skipped unparsable user {entry.get('dn')}: {exc}")

        logger.info("Enumerating groups...")
        groups = []
        for entry in collector.enumerate_groups():
            try:
                groups.append(parse_group_entry(entry))
            except Exception as exc:
                notes.append(f"Skipped unparsable group {entry.get('dn')}: {exc}")

        logger.info("Enumerating computers...")
        computers: list[ADComputer] = []
        for entry in collector.enumerate_computers():
            try:
                comp = parse_computer_entry(entry)
                comp.is_domain_controller = entry["dn"] in dc_dns
                computers.append(comp)
            except Exception as exc:
                notes.append(f"Skipped unparsable computer {entry.get('dn')}: {exc}")

        logger.info("Enumerating organizational units...")
        ous = []
        for entry in collector.enumerate_ous():
            attrs = entry.get("attributes", {})
            ous.append(
                ADOrganizationalUnit(
                    name=attrs.get("name", ""),
                    distinguished_name=entry.get("dn", ""),
                    gplink=attrs.get("gPLink"),
                )
            )

        domain_acl = []
        raw_sd = domain_info.get("raw_attributes", {}).get("nTSecurityDescriptor")
        if raw_sd:
            sd_bytes = raw_sd[0] if isinstance(raw_sd, list) else raw_sd
            if isinstance(sd_bytes, (bytes, bytearray)):
                domain_acl = parse_security_descriptor(bytes(sd_bytes))

        ad_domain = ADDomain(
            name=domain,
            distinguished_name=domain_info.get("dn", collector.base_dn),
            domain_sid=str(domain_info.get("attributes", {}).get("objectSid", "")) or None,
            domain_controllers=sorted(dc_dns),
            acl=domain_acl,
        )

    return DomainSnapshot(
        domain=ad_domain,
        users=users,
        groups=groups,
        computers=computers,
        ous=ous,
        collection_notes=notes,
    )
