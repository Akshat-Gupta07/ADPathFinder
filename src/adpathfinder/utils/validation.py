"""Validation helpers — mainly the scope guard that keeps enumeration
from accidentally walking outside the domain the operator is authorized
to assess."""
from __future__ import annotations

from .exceptions import ScopeViolationError


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def enforce_scope(target_domain: str, authorized_domain: str | None, force: bool = False) -> None:
    """Raise ScopeViolationError if target_domain is not within the
    authorized scope, unless the operator explicitly passes --force.

    This is a guard rail, not a security boundary enforced by the
    directory itself — it exists to prevent accidental scope creep
    during an engagement (e.g. a typo'd --server pointing at a
    production forest instead of the lab).
    """
    if authorized_domain is None:
        # No scope configured — the operator hasn't restricted scope.
        # We don't silently assume this is fine; the CLI surfaces a
        # warning in this case (see cli.py), but we don't hard-fail
        # since first-run configuration is common.
        return

    norm_target = normalize_domain(target_domain)
    norm_auth = normalize_domain(authorized_domain)

    in_scope = norm_target == norm_auth or norm_target.endswith("." + norm_auth)
    if not in_scope and not force:
        raise ScopeViolationError(
            f"Target domain '{target_domain}' is outside the authorized scope "
            f"'{authorized_domain}'. If this is intentional and you have written "
            f"authorization, re-run with --force."
        )


def validate_ldap_identifier(value: str, field_name: str = "identifier") -> str:
    """Basic sanity check / LDAP filter injection guard for user-supplied
    identifiers (sAMAccountName, DN fragments, group names) that get
    interpolated into LDAP filters."""
    if not value or not value.strip():
        raise ValueError(f"{field_name} must not be empty")
    dangerous_chars = ["(", ")", "\\", "\x00", "*"]
    # '*' is legitimately used as a wildcard in some lookups; callers that
    # need literal matching should call escape_ldap_filter_value instead.
    for ch in dangerous_chars:
        if ch in value and ch != "*":
            raise ValueError(f"{field_name} contains disallowed character: {ch!r}")
    return value


def escape_ldap_filter_value(value: str) -> str:
    """Escape a value for safe inclusion in an LDAP search filter,
    per RFC 4515."""
    escape_map = {
        "\\": r"\5c",
        "*": r"\2a",
        "(": r"\28",
        ")": r"\29",
        "\x00": r"\00",
    }
    return "".join(escape_map.get(ch, ch) for ch in value)
