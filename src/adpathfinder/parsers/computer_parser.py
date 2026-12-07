from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from ..models import ADComputer
from ..collectors.permissions_collector import parse_security_descriptor

UAC_ACCOUNTDISABLE = 0x0002
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_SERVER_TRUST_ACCOUNT = 0x1000  # identifies domain controllers

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_to_datetime(value: Any) -> datetime | None:
    try:
        ft = int(value)
    except (TypeError, ValueError):
        return None
    if ft <= 0:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=ft / 10)
    except (OverflowError, ValueError):
        return None


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def parse_computer_entry(entry: dict[str, Any]) -> ADComputer:
    attrs = entry.get("attributes", {})
    raw_attrs = entry.get("raw_attributes", {})
    uac = int(attrs.get("userAccountControl", 0) or 0)

    acl = []
    raw_sd = raw_attrs.get("nTSecurityDescriptor")
    if raw_sd:
        sd_bytes = raw_sd[0] if isinstance(raw_sd, list) else raw_sd
        if isinstance(sd_bytes, (bytes, bytearray)):
            acl = parse_security_descriptor(bytes(sd_bytes))

    return ADComputer(
        sam_account_name=attrs.get("sAMAccountName", ""),
        distinguished_name=entry.get("dn", ""),
        sid=str(attrs.get("objectSid", "")),
        dns_hostname=attrs.get("dNSHostName"),
        operating_system=attrs.get("operatingSystem"),
        user_account_control=uac,
        enabled=not bool(uac & UAC_ACCOUNTDISABLE),
        trusted_for_delegation=bool(uac & UAC_TRUSTED_FOR_DELEGATION),
        msds_allowed_to_delegate_to=_as_list(attrs.get("msDS-AllowedToDelegateTo")),
        msds_allowed_to_act_on_behalf_of_other_identity=_as_list(
            attrs.get("msDS-AllowedToActOnBehalfOfOtherIdentity")
        ),
        last_logon=_filetime_to_datetime(attrs.get("lastLogonTimestamp")),
        acl=acl,
    )
