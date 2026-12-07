from __future__ import annotations

from typing import Any

from ..models import ADGroup
from ..collectors.permissions_collector import parse_security_descriptor

PRIVILEGED_GROUP_NAMES = {
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "account operators", "backup operators", "print operators", "server operators",
}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def parse_group_entry(entry: dict[str, Any]) -> ADGroup:
    attrs = entry.get("attributes", {})
    raw_attrs = entry.get("raw_attributes", {})
    name = attrs.get("name", "")

    acl = []
    raw_sd = raw_attrs.get("nTSecurityDescriptor")
    if raw_sd:
        sd_bytes = raw_sd[0] if isinstance(raw_sd, list) else raw_sd
        if isinstance(sd_bytes, (bytes, bytearray)):
            acl = parse_security_descriptor(bytes(sd_bytes))

    return ADGroup(
        name=name,
        distinguished_name=entry.get("dn", ""),
        sid=str(attrs.get("objectSid", "")),
        members=_as_list(attrs.get("member")),
        acl=acl,
        is_privileged=name.strip().lower() in PRIVILEGED_GROUP_NAMES,
    )
