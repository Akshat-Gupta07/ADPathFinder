"""Normalizes a raw LDAP user entry into an ADUser model.

userAccountControl bit flags referenced here are the standard,
publicly-documented [MS-ADTS] values — not anything exploit-specific.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..models import ADUser
from ..collectors.permissions_collector import parse_security_descriptor

UAC_ACCOUNTDISABLE = 0x0002
UAC_DONT_REQUIRE_PREAUTH = 0x400000
UAC_TRUSTED_FOR_DELEGATION = 0x80000            # unconstrained delegation
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000  # constrained delegation w/ protocol transition

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_to_datetime(value: Any) -> datetime | None:
    try:
        ft = int(value)
    except (TypeError, ValueError):
        return None
    if ft <= 0:
        return None
    try:
        from datetime import timedelta
        return _FILETIME_EPOCH + timedelta(microseconds=ft / 10)
    except (OverflowError, ValueError):
        return None


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def parse_user_entry(entry: dict[str, Any]) -> ADUser:
    attrs = entry.get("attributes", {})
    raw_attrs = entry.get("raw_attributes", {})

    uac = int(attrs.get("userAccountControl", 0) or 0)

    acl = []
    raw_sd = raw_attrs.get("nTSecurityDescriptor")
    if raw_sd:
        sd_bytes = raw_sd[0] if isinstance(raw_sd, list) else raw_sd
        if isinstance(sd_bytes, (bytes, bytearray)):
            acl = parse_security_descriptor(bytes(sd_bytes))

    return ADUser(
        sam_account_name=attrs.get("sAMAccountName", ""),
        distinguished_name=entry.get("dn", ""),
        sid=str(attrs.get("objectSid", "")),
        display_name=attrs.get("displayName"),
        user_account_control=uac,
        enabled=not bool(uac & UAC_ACCOUNTDISABLE),
        admin_count=attrs.get("adminCount"),
        service_principal_names=_as_list(attrs.get("servicePrincipalName")),
        last_logon=_filetime_to_datetime(attrs.get("lastLogonTimestamp")),
        password_last_set=_filetime_to_datetime(attrs.get("pwdLastSet")),
        member_of=_as_list(attrs.get("memberOf")),
        primary_group_id=attrs.get("primaryGroupID"),
        acl=acl,
        msds_allowed_to_delegate_to=_as_list(attrs.get("msDS-AllowedToDelegateTo")),
        trusted_for_delegation=bool(uac & UAC_TRUSTED_FOR_DELEGATION),
        trusted_to_auth_for_delegation=bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
        does_not_require_preauth=bool(uac & UAC_DONT_REQUIRE_PREAUTH),
    )
