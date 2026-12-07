"""SQLite-backed storage for collected snapshots (supports Module
advanced features: cached LDAP results, snapshot comparison).

We store each DomainSnapshot as a timestamped JSON blob rather than a
fully normalized relational schema — the snapshot's own Pydantic model
is already the schema of record (and keeping JSON round-trippable is
what makes `adpathfinder analyze --input file.json` and the database
path interchangeable).
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Session

from ..models import DomainSnapshot


class Base(DeclarativeBase):
    pass


class SnapshotRecord(Base):
    __tablename__ = "snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain = Column(String(255), nullable=False, index=True)
    collected_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    data = Column(Text, nullable=False)  # full DomainSnapshot JSON


class SnapshotStore:
    def __init__(self, db_path: str = "data/adpathfinder.db") -> None:
        self.engine = create_engine(f"sqlite:///{db_path}")
        Base.metadata.create_all(self.engine)

    def save(self, snapshot: DomainSnapshot) -> int:
        with Session(self.engine) as session:
            record = SnapshotRecord(
                domain=snapshot.domain.name,
                collected_at=snapshot.collected_at,
                data=snapshot.model_dump_json(),
            )
            session.add(record)
            session.commit()
            return record.id

    def load(self, record_id: int) -> DomainSnapshot:
        with Session(self.engine) as session:
            record = session.get(SnapshotRecord, record_id)
            if record is None:
                raise ValueError(f"No snapshot found with id {record_id}")
            return DomainSnapshot.model_validate_json(record.data)

    def latest(self, domain: str | None = None) -> DomainSnapshot | None:
        with Session(self.engine) as session:
            query = session.query(SnapshotRecord)
            if domain:
                query = query.filter(SnapshotRecord.domain == domain)
            record = query.order_by(SnapshotRecord.collected_at.desc()).first()
            if record is None:
                return None
            return DomainSnapshot.model_validate_json(record.data)

    def list_snapshots(self, domain: str | None = None) -> list[dict]:
        with Session(self.engine) as session:
            query = session.query(SnapshotRecord.id, SnapshotRecord.domain, SnapshotRecord.collected_at)
            if domain:
                query = query.filter(SnapshotRecord.domain == domain)
            rows = query.order_by(SnapshotRecord.collected_at.desc()).all()
            return [{"id": r.id, "domain": r.domain, "collected_at": r.collected_at.isoformat()} for r in rows]


def diff_snapshots(old: DomainSnapshot, new: DomainSnapshot) -> dict[str, list[str]]:
    """Compares two snapshots and reports newly introduced dangerous
    permissions / delegation configs (advanced feature, spec section 6)."""
    changes: dict[str, list[str]] = {
        "new_unconstrained_delegation": [],
        "new_dangerous_acl_trustees": [],
        "new_privileged_members": [],
    }

    old_unconstrained = {u.distinguished_name for u in old.users if u.trusted_for_delegation}
    old_unconstrained |= {c.distinguished_name for c in old.computers if c.trusted_for_delegation}
    new_unconstrained = {u.distinguished_name for u in new.users if u.trusted_for_delegation}
    new_unconstrained |= {c.distinguished_name for c in new.computers if c.trusted_for_delegation}
    changes["new_unconstrained_delegation"] = sorted(new_unconstrained - old_unconstrained)

    def acl_trustees(snapshot: DomainSnapshot) -> set[tuple[str, str, str]]:
        out = set()
        for obj in list(snapshot.users) + list(snapshot.groups) + list(snapshot.computers):
            for ace in obj.acl:
                for right in ace.rights:
                    out.add((obj.distinguished_name, ace.trustee_sid, right))
        return out

    old_trustees = acl_trustees(old)
    new_trustees = acl_trustees(new)
    changes["new_dangerous_acl_trustees"] = [
        f"{obj} :: {sid} :: {right}" for obj, sid, right in sorted(new_trustees - old_trustees)
    ]

    old_priv_groups = {g.distinguished_name: set(g.members) for g in old.groups if g.is_privileged}
    new_priv_groups = {g.distinguished_name: set(g.members) for g in new.groups if g.is_privileged}
    for group_dn, new_members in new_priv_groups.items():
        old_members = old_priv_groups.get(group_dn, set())
        added = new_members - old_members
        changes["new_privileged_members"].extend(f"{group_dn} :: {m}" for m in sorted(added))

    return changes
