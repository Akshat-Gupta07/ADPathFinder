"""Security descriptor parsing (part of Module A / feeds Module B).

Active Directory stores each object's access control list in the binary
nTSecurityDescriptor attribute. To find dangerous permissions (who can
reset a password, who can write to a computer's delegation attributes,
etc.) we need to parse that binary structure into a list of ACEs. This
is identical in spirit to what any AD administration tool (including
built-in ones like dsacls.exe and ADUC) does to display "Effective
Permissions" — it is read-only interpretation of data the directory
already exposed to the authenticated reader.

We rely on impacket's ldaptypes module for the binary SECURITY_DESCRIPTOR
/ ACE parsing, since re-implementing the MS-DTYP structures by hand is
error-prone and impacket's implementation is well-tested.

Correctness notes from the 2026-11 architecture review (see
docs/architecture.md "Permission interpretation correctness" section):

1. Ownership is now modeled. An object's OWNER has an implicit, always-
   present right to rewrite the DACL regardless of what the DACL itself
   says (this is a core Windows security-descriptor semantic, not an AD
   quirk) — so the owner SID is parsed out of the security descriptor and
   emitted as a synthetic ACE with right "Owns", exactly as dangerous as
   WriteOwner/WriteDacl for attack-path purposes.

2. DS_WRITE_PROP (property-write) is now scope-aware. The previous
   version collapsed ANY property-write ACE into "GenericWrite",
   regardless of whether the ACE was scoped to a single, often-harmless
   attribute (e.g. "write just the description field") via an OBJECT ACE's
   ObjectType GUID, or genuinely unscoped (write ALL properties — the
   actually-dangerous case). This produced false positives on narrowly
   scoped ACEs. Now: an unscoped write-property right is still treated as
   GenericWrite; a scoped one is only treated as GenericWrite-equivalent
   when the specific attribute is itself security-relevant (member,
   servicePrincipalName, msDS-AllowedToActOnBehalfOfOtherIdentity,
   msDS-KeyCredentialLink — see SENSITIVE_PROPERTY_GUIDS). A scoped write
   to anything else (e.g. "description", "telephoneNumber") is not
   reported as a dangerous right at all.

3. Explicit DENY ACEs are now parsed (previously silently skipped
   entirely) and, per-trustee, subtracted from that trustee's ALLOW
   rights on the same object. AD's real DACL evaluation is order- and
   inheritance-sensitive in ways this simplification does not fully
   reproduce; this applies the common, Windows-canonical-ACE-ordering
   assumption that an explicit DENY for a SID always takes precedence
   over an explicit ALLOW for the same SID+right, which holds for the
   overwhelming majority of real-world DACLs (Windows itself writes new
   explicit ACEs in canonical order: explicit deny, explicit allow,
   inherited). It does not model a DENY that only applies via a
   different inheritance scope than the matching ALLOW. See
   docs/limitations.md.
"""
from __future__ import annotations

from ..models import ACE
from ..utils.logging import get_logger

logger = get_logger()

# Extended-rights / control-access GUIDs relevant to privilege escalation.
# Mapping kept minimal and documented — these are the well-known GUIDs
# published by Microsoft in [MS-ADTS] for control access rights (the same
# public GUIDs embedded in every open-source AD tooling project, including
# Microsoft's own documentation — there is nothing sensitive about them).
CONTROL_ACCESS_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "00299570-246d-11d0-a768-00aa006e0529": "User-Force-Change-Password",
}

# Schema attribute GUIDs for properties where a *scoped* write right is
# still dangerous on its own, published in Microsoft's AD schema
# documentation (schemaIDGUID of the attributeSchema object).
SENSITIVE_PROPERTY_GUIDS = {
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "member",
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "servicePrincipalName",
    "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "5b47d60f-6090-40b2-9f37-2a4de88f3063": "msDS-KeyCredentialLink",
}

# ACCESS_MASK bit flags we care about (subset of the full MS-DTYP mask).
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_GENERIC_WRITE = 0x40000000
ADS_RIGHT_WRITE_DACL = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_CONTROL_ACCESS = 0x00000100  # extended right, used w/ ObjectType GUID
ADS_RIGHT_DS_WRITE_PROP = 0x00000020


def _rights_from_mask(mask: int, object_type_guid: str | None, is_object_ace: bool) -> list[str]:
    """Translate an ACCESS_MASK into right names.

    `is_object_ace` distinguishes ACCESS_ALLOWED_OBJECT_ACE/
    ACCESS_DENIED_OBJECT_ACE (which CAN scope DS_WRITE_PROP to one
    attribute via ObjectType) from a plain ACCESS_ALLOWED_ACE (which
    cannot scope it at all — DS_WRITE_PROP there always means "all
    properties").
    """
    rights: list[str] = []
    if mask & ADS_RIGHT_GENERIC_ALL:
        rights.append("GenericAll")
    if mask & ADS_RIGHT_GENERIC_WRITE:
        rights.append("GenericWrite")
    if mask & ADS_RIGHT_WRITE_DACL:
        rights.append("WriteDacl")
    if mask & ADS_RIGHT_WRITE_OWNER:
        rights.append("WriteOwner")
    if mask & ADS_RIGHT_CONTROL_ACCESS and object_type_guid:
        right_name = CONTROL_ACCESS_GUIDS.get(object_type_guid.lower())
        if right_name:
            rights.append(right_name)
    if mask & ADS_RIGHT_DS_WRITE_PROP:
        if is_object_ace and object_type_guid:
            # Scoped to one specific attribute. Only treat as dangerous
            # when that attribute is itself security-relevant; a scoped
            # write to an ordinary attribute is not reported as a right
            # at all (see module docstring point 2).
            sensitive_attr = SENSITIVE_PROPERTY_GUIDS.get(object_type_guid.lower())
            if sensitive_attr:
                rights.append("GenericWrite")
        else:
            # Unscoped — applies to every writable property on the object.
            rights.append("GenericWrite")
    return rights


def _extract_ace_fields(ace) -> tuple[str, int, str, str | None, bool]:
    """Returns (trustee_sid, mask, ace_type_name, object_type_guid, is_object_ace)."""
    ace_type_name = ace["TypeName"]
    ace_data = ace["Ace"]
    mask = ace_data["Mask"]["Mask"]
    sid_obj = ace_data["Sid"]
    trustee_sid = sid_obj.formatCanonical() if hasattr(sid_obj, "formatCanonical") else str(sid_obj)

    is_object_ace = "OBJECT_ACE" in ace_type_name
    object_type_guid = None
    if is_object_ace:
        object_type_raw = ace_data.get("ObjectType")
        if object_type_raw:
            try:
                object_type_guid = str(object_type_raw)
            except Exception:
                object_type_guid = None

    return trustee_sid, mask, ace_type_name, object_type_guid, is_object_ace


def parse_security_descriptor(raw_sd: bytes, sid_resolver=None) -> list[ACE]:
    """Parse a raw nTSecurityDescriptor blob into a list of ACE models.

    sid_resolver: optional callable(sid_str) -> display name, used to
    make evidence human-readable. Falls back to the raw SID when absent
    or when the SID can't be resolved (e.g. offline analysis).
    """
    aces: list[ACE] = []
    try:
        from impacket.ldap import ldaptypes
    except ImportError:
        logger.warning("impacket not available — skipping security descriptor parsing")
        return aces

    try:
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=raw_sd)
    except Exception as exc:
        logger.debug("Failed to parse security descriptor: %s", exc)
        return aces

    # --- Ownership: always-present implicit WriteDacl-equivalent right ----
    try:
        owner_sid_obj = sd.get("OwnerSid")
        if owner_sid_obj:
            owner_sid = (
                owner_sid_obj.formatCanonical() if hasattr(owner_sid_obj, "formatCanonical") else str(owner_sid_obj)
            )
            owner_name = sid_resolver(owner_sid) if sid_resolver else None
            aces.append(
                ACE(
                    trustee_sid=owner_sid,
                    trustee_name=owner_name,
                    rights=["Owns"],
                    ace_type="OWNER",
                    inherited=False,
                    raw_attribute="nTSecurityDescriptor.OwnerSid",
                )
            )
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("Failed to parse security descriptor owner: %s", exc)

    dacl = sd.get("Dacl")
    if dacl is None:
        return aces

    # First pass: collect every ALLOW and DENY ACE's rights, keyed by
    # trustee, so DENY can be subtracted from ALLOW per-trustee before we
    # ever emit a finding (see module docstring point 3).
    allow_by_trustee: dict[str, dict[str, bool]] = {}   # sid -> {right: inherited}
    deny_rights_by_trustee: dict[str, set[str]] = {}
    trustee_names: dict[str, str | None] = {}

    for raw_ace in dacl.aces:
        try:
            trustee_sid, mask, ace_type_name, object_type_guid, is_object_ace = _extract_ace_fields(raw_ace)
            is_allow = "ALLOWED" in ace_type_name
            is_deny = "DENIED" in ace_type_name
            if not is_allow and not is_deny:
                continue  # audit/callback/compound ACE types are out of scope

            rights = _rights_from_mask(mask, object_type_guid, is_object_ace)
            if not rights:
                continue

            trustee_names.setdefault(trustee_sid, sid_resolver(trustee_sid) if sid_resolver else None)
            inherited = bool(raw_ace["AceFlags"] & 0x10) if "AceFlags" in raw_ace.fields else False

            if is_allow:
                bucket = allow_by_trustee.setdefault(trustee_sid, {})
                for right in rights:
                    # If this right is already recorded as non-inherited, keep
                    # it that way (explicit beats inherited for our purposes).
                    bucket[right] = bucket.get(right, True) and inherited
            else:
                deny_rights_by_trustee.setdefault(trustee_sid, set()).update(rights)
        except Exception as exc:  # pragma: no cover - defensive, one bad ACE shouldn't kill the run
            logger.debug("Skipping unparsable ACE: %s", exc)
            continue

    # Second pass: subtract DENY from ALLOW per-trustee, emit one ACE model
    # per trustee carrying their net granted rights on this object.
    for trustee_sid, rights_map in allow_by_trustee.items():
        denied = deny_rights_by_trustee.get(trustee_sid, set())
        net_rights = [r for r in rights_map if r not in denied]
        if not net_rights:
            continue
        # An ACE is reported as inherited only if every one of its net
        # rights came from an inherited ACE.
        inherited = all(rights_map[r] for r in net_rights)
        aces.append(
            ACE(
                trustee_sid=trustee_sid,
                trustee_name=trustee_names.get(trustee_sid),
                rights=net_rights,
                ace_type="ALLOW",
                inherited=inherited,
                raw_attribute="nTSecurityDescriptor",
            )
        )

    return aces


def aggregate_rights_by_trustee(aces: list[ACE]) -> dict[str, set[str]]:
    """Unions every right a given trustee holds across ALL of their ACEs
    on one object into a single set.

    This matters for any check that requires MULTIPLE rights to be held
    *together* by the same principal (DCSync requires both
    DS-Replication-Get-Changes and DS-Replication-Get-Changes-All) — in
    real Active Directory, each extended right is granted via its own
    separate ACE (one ACE per ObjectType GUID), so checking "does this
    single ACE grant both rights" almost never matches even when the
    trustee genuinely holds both. Callers needing a combined-rights check
    must aggregate across all of a trustee's ACEs first, which is what
    this function does.
    """
    out: dict[str, set[str]] = {}
    for ace in aces:
        out.setdefault(ace.trustee_sid, set()).update(ace.rights)
    return out
