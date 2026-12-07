"""Core data models.

Everything the collectors produce, the detectors consume, the graph is
built from, and the reports render is a Pydantic model defined here.
Centralizing this is what lets each pipeline stage be tested in
isolation with plain JSON fixtures instead of a live directory.
"""
from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class Severity(str, enum.Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFORMATIONAL: 0,
        }
        return order[self]


class Confidence(str, enum.Enum):
    CONFIRMED = "Confirmed"        # directly observed in directory data
    LIKELY = "Likely"              # strong indicator, some inference
    POSSIBLE = "Possible"          # heuristic, needs manual verification


class ObjectType(str, enum.Enum):
    USER = "User"
    GROUP = "Group"
    COMPUTER = "Computer"
    DOMAIN = "Domain"
    OU = "OrganizationalUnit"
    GPO = "GroupPolicyObject"


class EdgeType(str, enum.Enum):
    MEMBER_OF = "MemberOf"
    ADMIN_TO = "AdminTo"             # NOTE: not currently produced — see KNOWN_UNPRODUCED_EDGE_TYPES below
    GENERIC_ALL = "GenericAll"
    GENERIC_WRITE = "GenericWrite"
    WRITE_DACL = "WriteDacl"
    WRITE_OWNER = "WriteOwner"
    OWNS = "Owns"
    DCSYNC = "DCSync"
    FORCE_CHANGE_PASSWORD = "ForceChangePassword"
    ALLOWED_TO_DELEGATE = "AllowedToDelegate"
    ALLOWED_TO_ACT_ON_BEHALF_OF = "AllowedToActOnBehalfOf"
    HAS_SESSION = "HasSession"       # reserved for future session-based collection
    CONTAINS = "Contains"            # OU/container structural edge


# Edge types that exist in this enum but that NOTHING in collectors/graph
# currently produces, because the underlying collection (local-admin-group
# membership via SAMR/registry for AdminTo, interactive-session data for
# HasSession) is out of scope for this version. Listed explicitly — rather
# than left to be discovered by a future maintainer who assumes "it's in
# the enum, so it must be collected" — per the architecture review that
# flagged this as a real gap (see docs/limitations.md).
KNOWN_UNPRODUCED_EDGE_TYPES = {EdgeType.ADMIN_TO, EdgeType.HAS_SESSION}


# ---------------------------------------------------------------------------
# Raw AD object models (output of collectors / parsers)
# ---------------------------------------------------------------------------

class ACE(BaseModel):
    """A single parsed Access Control Entry relevant to privilege analysis."""
    trustee_sid: str
    trustee_name: str | None = None
    rights: list[str] = Field(default_factory=list)   # e.g. ["GenericAll"]
    ace_type: str = "ALLOW"
    inherited: bool = False
    raw_attribute: str | None = None  # source attribute, for evidence


class ADUser(BaseModel):
    object_type: ObjectType = ObjectType.USER
    sam_account_name: str
    distinguished_name: str
    sid: str
    display_name: str | None = None
    user_account_control: int = 0
    enabled: bool = True
    admin_count: int | None = None
    service_principal_names: list[str] = Field(default_factory=list)
    last_logon: datetime | None = None
    password_last_set: datetime | None = None
    member_of: list[str] = Field(default_factory=list)  # group DNs
    primary_group_id: int | None = None
    acl: list[ACE] = Field(default_factory=list)
    msds_allowed_to_delegate_to: list[str] = Field(default_factory=list)
    trusted_for_delegation: bool = False           # unconstrained delegation flag
    trusted_to_auth_for_delegation: bool = False   # constrained delegation (protocol transition)
    does_not_require_preauth: bool = False         # AS-REP roastable flag
    extra_attributes: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_kerberoastable(self) -> bool:
        return self.enabled and len(self.service_principal_names) > 0


class ADGroup(BaseModel):
    object_type: ObjectType = ObjectType.GROUP
    name: str
    distinguished_name: str
    sid: str
    members: list[str] = Field(default_factory=list)  # member DNs
    acl: list[ACE] = Field(default_factory=list)
    is_privileged: bool = False
    extra_attributes: dict[str, Any] = Field(default_factory=dict)


class ADComputer(BaseModel):
    object_type: ObjectType = ObjectType.COMPUTER
    sam_account_name: str
    distinguished_name: str
    sid: str
    dns_hostname: str | None = None
    operating_system: str | None = None
    user_account_control: int = 0
    enabled: bool = True
    trusted_for_delegation: bool = False
    msds_allowed_to_delegate_to: list[str] = Field(default_factory=list)
    msds_allowed_to_act_on_behalf_of_other_identity: list[str] = Field(default_factory=list)
    is_domain_controller: bool = False
    last_logon: datetime | None = None
    acl: list[ACE] = Field(default_factory=list)
    extra_attributes: dict[str, Any] = Field(default_factory=dict)


class ADOrganizationalUnit(BaseModel):
    object_type: ObjectType = ObjectType.OU
    name: str
    distinguished_name: str
    gplink: str | None = None
    child_dns: list[str] = Field(default_factory=list)


class ADDomain(BaseModel):
    object_type: ObjectType = ObjectType.DOMAIN
    name: str
    distinguished_name: str
    domain_sid: str | None = None
    domain_controllers: list[str] = Field(default_factory=list)
    functional_level: str | None = None
    password_policy: dict[str, Any] = Field(default_factory=dict)
    # The domain root (NC head) object's own ACL. This matters specifically
    # because DS-Replication-Get-Changes / Get-Changes-All (the DCSync
    # permission pair) are granted HERE in real Active Directory — not on
    # an arbitrary group. A 2026-11 architecture-review finding: earlier
    # versions of this project had no field to carry this data at all,
    # which meant DCSync could only ever be represented against whatever
    # object happened to carry the ACE, never correctly against the actual
    # domain object real-world DCSync grants are made on.
    acl: list[ACE] = Field(default_factory=list)


class DomainSnapshot(BaseModel):
    """Full output of a `collect` run — the unit everything downstream
    (analyze, graph, paths, report) consumes. Serializable to JSON so
    offline analysis works without ever touching a directory again."""
    collected_at: datetime = Field(default_factory=datetime.utcnow)
    domain: ADDomain
    users: list[ADUser] = Field(default_factory=list)
    groups: list[ADGroup] = Field(default_factory=list)
    computers: list[ADComputer] = Field(default_factory=list)
    ous: list[ADOrganizationalUnit] = Field(default_factory=list)
    collection_notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Detection findings
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    finding_id: str
    title: str
    affected_object: str              # DN or SID of the affected object
    affected_object_name: str
    detector: str                     # which detector module produced this
    detection_logic: str
    supporting_attributes: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    severity: Severity
    confidence: Confidence
    cwe_reference: str | None = None
    security_impact: str
    remediation: str


# ---------------------------------------------------------------------------
# Graph / attack path models
# ---------------------------------------------------------------------------

class GraphEdgeEvidence(BaseModel):
    source: str
    target: str
    edge_type: EdgeType
    evidence: str
    confidence: Confidence = Confidence.CONFIRMED


class AttackPathHop(BaseModel):
    source: str
    source_name: str
    target: str
    target_name: str
    edge_type: EdgeType
    evidence: str
    confidence: Confidence


class AttackPath(BaseModel):
    path_id: str
    source: str
    source_name: str
    destination: str
    destination_name: str
    hops: list[AttackPathHop]
    risk_score: float
    severity: Severity
    confidence: Confidence
    explanation: str

    @property
    def length(self) -> int:
        return len(self.hops)
