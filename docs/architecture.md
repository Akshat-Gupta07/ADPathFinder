# Architecture

## Pipeline overview

```mermaid
flowchart TD
    AD[Active Directory Domain] -->|LDAP/LDAPS, paginated reads| LDAP[LDAP Enumeration Engine\ncollectors/ldap_collector.py]
    LDAP --> NORM[Data Normalization Layer\nparsers/*.py]
    NORM --> SNAP[(DomainSnapshot\nJSON on disk)]
    SNAP --> DET[Security Analysis Engine\ndetectors/*.py]
    SNAP --> GRAPHB[Attack Relationship Graph\ngraph/builder.py]
    GRAPHB --> PATH[Attack Path Analysis Engine\ngraph/path_analyzer.py]
    PATH --> RISK[Risk Scoring Engine\nscoring/risk_engine.py]
    DET --> REPORT[Reporting & Visualization\nreporting/*.py]
    RISK --> REPORT
    REPORT --> OUT[HTML / JSON / Markdown\n+ interactive PyVis graph]
```

## Why a DomainSnapshot JSON file sits in the middle

Every stage after `collect` takes a `DomainSnapshot` JSON file as input, not a live
connection. This is the single architectural decision that makes most of the rest of the
spec possible:

- **Offline analysis** (spec §6) falls out for free — `analyze`/`graph`/`paths`/`report` never
  import `ldap3` at all in their hot path.
- **Testability** (spec §9) — every detector, the graph builder, and the path analyzer are
  tested against a synthetic `DomainSnapshot` built directly in Python (a plain in-memory
  model, no mocking framework needed for those layers). Only the LDAP layer itself needs a
  mocked-server integration test, since it's the one module that actually talks to a socket.
- **Snapshot diffing / incremental analysis** (spec §6) — two JSON files, diffed.
- **Reproducibility** — a report can always be regenerated from the exact snapshot that
  produced it, without re-touching the directory.

## Module boundaries

| Module | Pure? | Depends on network? | Depends on other modules |
|---|---|---|---|
| `collectors/ldap_collector.py` | No (I/O) | Yes | — |
| `collectors/permissions_collector.py` | Yes | No | `models` |
| `collectors/domain_collector.py` | No (I/O) | Yes (via `ldap_collector`) | `ldap_collector`, `parsers` |
| `parsers/*.py` | Yes | No | `models`, `permissions_collector` |
| `detectors/*.py` | Yes | No | `models` only |
| `graph/relationships.py` | Yes | No | `models` |
| `graph/builder.py` | Yes | No | `relationships` |
| `graph/path_analyzer.py` | Yes | No | `builder`, `scoring` |
| `scoring/risk_engine.py` | Yes | No | `models` |
| `reporting/*.py` | No (I/O) | No | `models` |
| `storage/database.py` | No (I/O) | No | `models` |

"Pure" here means: given the same inputs, always the same output, no I/O, no mutation of
inputs. Every pure module is covered by unit tests that construct inputs directly — no
database, no filesystem, no network needed to test the logic that actually decides what a
finding or a path is.

## Graph data model

Nodes are keyed by an object's `distinguishedName` (or, for unresolved delegation targets
like an SPN string, the raw string itself — these still render usefully in a path even
without full object metadata). Each node carries:

```
label: str              # display name (sAMAccountName / group name)
object_type: str        # "User" | "Group" | "Computer" | "OrganizationalUnit" | "Unknown"
is_privileged: bool      # True for users with adminCount=1, groups in the privileged list
is_domain_controller: bool
enabled: bool
```

Edges are directed, `source -> target` meaning "source holds some capability over target"
(for ACL-derived edges) or "source is a member of target" (for `MemberOf`). Because a single
ordered pair of objects can have multiple distinct relationships (e.g. both `MemberOf` and a
separate `GenericWrite` ACE), edges carry a `relations: list[dict]` attribute rather than a
single type — each entry has its own `edge_type`, `evidence`, and `confidence`, so no
relationship is ever silently dropped when two relationship types happen to connect the same
pair of nodes.

## Permission interpretation correctness (2026-11 review)

A few AD-specific semantics are easy to get subtly wrong even with working code, and this
project had three real instances of exactly that, all caught by writing a test that
actually exercised the claimed behavior rather than trusting the code's apparent logic:

1. **DCSync requires two rights held together by one trustee, and they're normally granted
   as two separate ACEs.** `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All`
   each get their own ACE (each extended right carries its own ObjectType GUID, so one ACE
   can't encode two of them). A check that only looked within a single ACE's rights would
   almost never fire even when DCSync is genuinely configured. `permissions_collector.py`
   now aggregates a trustee's rights across all of their ACEs on one object before anything
   downstream evaluates a combined-rights condition.
2. **DCSync is granted on the domain root, not an arbitrary object.** The data model
   (`models.ADDomain`) had no field to carry an ACL at all until this review — meaning even
   correct DCSync *logic* had nowhere realistic to point at. The domain root is now a
   first-class graph node, always treated as privileged, with its own collected and parsed
   ACL.
3. **A scoped property-write ACE is not the same thing as GenericWrite.** An ACE restricted
   to one attribute via an OBJECT ACE's ObjectType GUID is usually harmless (e.g., write
   access to `description`) and was previously reported at the same severity as an unscoped
   write-all-properties right. Now scope-aware — see `docs/detection_logic.md`.

The broader lesson generalized into working practice here: **anywhere a check requires
multiple conditions to hold "together," verify they're actually being evaluated at the same
scope the real system uses** (per-ACE vs. per-trustee-aggregated, in this case) — a check
that looks locally correct can still be checking the wrong thing entirely.

## Path analysis: "reachable" vs "exploitable"

`path_analyzer.py` is explicit about a distinction the spec calls out directly: not every
graph path is an attack path. A chain of pure `MemberOf` edges shows structural reachability
("this user's groups are nested under that OU's security group") but doesn't by itself prove
an escalation primitive exists. `EXPLOITABLE_EDGE_TYPES` defines which relationship types
actually represent a privilege-granting capability (`GenericAll`, `WriteDacl`, `DCSync`,
delegation abuse, etc.); a computed `AttackPath` is labeled informational-only severity
unless at least one hop is in that set, and the path's own `explanation` field says so in
plain language rather than leaving it to the reader to notice.

**One wrinkle the 2026-11 review found in this logic:** a `MemberOf` edge is not *always*
"merely structural." If the specific hop's own target is itself a privileged group, that
hop is not a stepping stone awaiting further exploitation — it is membership, in full,
right now, regardless of which AD mechanism established it (explicit `member`/`memberOf`,
or the `primaryGroupID`-based "hidden admin" technique — see `docs/detection_logic.md`). The
original version of this module scored that case as low as "Low" severity and labeled it
"Informational," identical to a harmless intermediate group hop. `path_analyzer.py` now
treats a path's final `MemberOf` hop landing on a privileged destination as a confirmed,
realized compromise, and `scoring/risk_engine.py` weights it accordingly (see
`docs/risk_scoring.md`).

**Another consistency fix:** the default-privileged-principal exclusion (SYSTEM,
Administrators, Domain/Enterprise Admins) was applied in `detectors/acl_detector.py` but
not in `graph/relationships.py`, so the interactive graph and path analysis saw noisy edges
the findings report correctly suppressed. Both now apply the identical exclusion list.
