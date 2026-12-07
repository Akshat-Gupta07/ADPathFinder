# ADPathFinder — Enterprise Active Directory Attack Path Analyzer

A read-only, evidence-backed Active Directory security assessment framework. ADPathFinder
enumerates a domain over LDAP, detects known misconfiguration patterns (dangerous ACLs,
Kerberoasting exposure, insecure delegation, privilege sprawl), builds a relationship graph,
and computes ranked, risk-scored attack paths from a chosen low-privileged identity to
sensitive targets — then turns all of that into a report a client can actually read.

> **Authorized use only.** This tool is for assessments you are explicitly authorized to
> perform, or for isolated lab environments you control. It never writes to the directory,
> never touches credentials beyond a single in-memory bind, and never attempts exploitation —
> see [Security Considerations](#security-considerations) below.

## Table of contents

- [Problem statement](#problem-statement)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Authentication methods](#authentication-methods)
- [CLI usage](#cli-usage)
- [Example output](#example-output)
- [Running the tests](#running-the-tests)
- [Security considerations](#security-considerations)
- [Limitations](#limitations)
- [Future improvements](#future-improvements)

## Problem statement

Most AD compromises are not zero-days — they're chains of individually "fine-looking"
misconfigurations (a help-desk group with `GenericAll` on a privileged group, a forgotten
`GenericWrite`, an old service account with pre-auth disabled) that combine into a short
path from "any domain user" to Domain Admins. Spotting this by reading ACLs one object at a
time doesn't scale past a few dozen objects. ADPathFinder enumerates the whole picture,
models it as a graph, and surfaces the paths — with the exact directory evidence for every
hop, so a finding is never "trust me," it's "here is the ACE."

## Architecture

```mermaid
flowchart TD
    A[Active Directory Domain] --> B[LDAP Enumeration Engine]
    B --> C[Data Normalization Layer]
    C --> D[Security Analysis Engine]
    D --> E[Misconfiguration Detection Modules]
    C --> F[Attack Relationship Graph]
    F --> G[Attack Path Analysis Engine]
    G --> H[Risk Scoring Engine]
    E --> I[Reporting and Visualization]
    H --> I
```

| Module | Location | Responsibility |
|---|---|---|
| A — Enumeration | `collectors/` | Read-only LDAP queries, paginated, LDAPS-capable |
| — Normalization | `parsers/` | Raw LDAP dict → validated Pydantic models |
| B — Detection | `detectors/` | Pure functions: `(Snapshot, rules) -> list[Finding]` |
| C — Graph | `graph/builder.py`, `graph/relationships.py` | Snapshot → NetworkX `DiGraph` |
| D — Path Analysis | `graph/path_analyzer.py` | Shortest/alternative paths, choke points |
| E — Risk Scoring | `scoring/risk_engine.py` | Transparent, documented scoring heuristic |
| F — Reporting | `reporting/` | HTML / JSON / Markdown / interactive graph |
| Storage | `storage/database.py` | SQLite snapshot cache, snapshot diffing |
| CLI | `cli.py` | Typer commands tying it all together |

Every stage after `collect` works **offline** — `analyze`, `graph`, `paths`, and `report` all
read a plain JSON `DomainSnapshot` file and never touch the network.

## Installation

```bash
git clone <this-repo>
cd ADPathFinder
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .                 # installs the `adpathfinder` command
```

Docker (optional):

```bash
docker build -t adpathfinder .
docker run --rm -it -v $(pwd)/data:/app/data adpathfinder --help
```

## Configuration

Edit `config/settings.yaml` and `config/detection_rules.yaml`, or override at runtime via
environment variables (see `.env.example`). The most important setting is the **scope
guard**:

```yaml
scope:
  authorized_domain: "lab.local"   # collect refuses any other domain unless --force
```

This exists to catch a mistyped `--server` before it enumerates a domain you weren't
authorized to touch — it is a safety rail, not a security boundary.

## Authentication methods

| `--auth` value | Mechanism | Notes |
|---|---|---|
| `ldap` (default) | Simple bind | Plain username/password over LDAP or LDAPS |
| `ntlm` | NTLM bind | `DOMAIN\username` |
| `kerberos` | SASL/GSSAPI | Uses the local Kerberos ticket cache (`kinit` first) |

Passwords are **never** taken as a CLI argument or environment variable by default —
`collect` prompts for one interactively (`getpass`) and holds it only in a local variable
for the duration of the bind call. Log output is passed through a redaction filter
(`utils/logging.py`) as defense in depth.

## CLI usage

```bash
# 1. Enumerate a domain (read-only)
adpathfinder collect --domain lab.local --server 192.168.56.10 --username auditor --auth ldap \
    --output ./data/domain.json

# 2. Run all detectors
adpathfinder analyze --input ./data/domain.json --output ./data/findings.json

# 3. Build and export the attack relationship graph
adpathfinder graph --input ./data/domain.json --output ./reports/attack_graph.html

# 4. Find attack paths from a low-privileged user to a sensitive target
adpathfinder paths --input ./data/domain.json --source jsmith --target "Domain Admins" --all

# 5. Generate a full report
adpathfinder report --input ./data/domain.json --format html --source jsmith

# Utility
adpathfinder validate --input ./data/domain.json
adpathfinder version
```

Every command has `--help` with full flag documentation.

## Example output

Running the full pipeline against `examples/sample_domain.json` (a synthetic lab dataset
with deliberate misconfigurations) produces, among others:

```
Critical   acl_detector         GenericAll granted to 'Help Desk' on 'Domain Admins'
Critical   delegation_detector  Unconstrained delegation enabled on 'WEB01$'
Critical   kerberoast_detector  Kerberoastable service account: svc_sql
High       kerberoast_detector  AS-REP roastable account: legacy_svc
```

And the path command:

```
$ adpathfinder paths --input examples/sample_domain.json --source lowpriv --target "Domain Admins"
Medium (48.5/100)  lowpriv -> Help Desk -> Domain Admins
  Path traverses 2 relationship(s) from 'lowpriv' to 'Domain Admins'. At least one hop is a
  privilege-granting relationship (not merely group membership), meaning this path represents
  a plausible escalation route rather than just structural reachability.
```

See `examples/sample_domain.json` to inspect or extend the sample dataset, and
`docs/detection_logic.md` for exactly how each finding above was derived.

## Running the tests

```bash
pip install -r requirements.txt
pytest --cov=adpathfinder --cov-report=term-missing
```

The suite includes unit tests for every detector (positive **and** negative cases), graph
construction, the path-analysis algorithms, the risk-scoring formula, LDAP parsers (including
malformed-attribute handling), report generation, and the CLI; plus an integration test that
runs the full collection pipeline against a mocked LDAP server. A real-lab integration test
class exists but is skipped unless `ADPATHFINDER_LIVE_LAB_SERVER` is set — see
`scripts/setup_lab.md`.

## Security considerations

- **Read-only by design.** `LDAPCollector` never calls `.modify()`, `.add()`, `.delete()`, or
  any password-reset extension — there is no code path in this project that writes to a
  directory.
- **No exploitation.** Detectors report *configuration state* (an ACE, a UAC flag, an
  attribute value) — they never request a service ticket, an AS-REP, or attempt to abuse
  delegation. "Kerberoastable" means "has an SPN and is enabled," not "was kerberoasted."
- **Credential handling.** Passwords are prompted interactively, held in local variables
  only, never logged (redaction filter), never written to a snapshot, and never persisted
  anywhere by this tool.
- **Scope guard.** `enforce_scope()` blocks `collect` from targeting a domain outside the
  configured `authorized_domain` unless `--force` is explicitly passed.

## Limitations

See `docs/limitations.md` for the full list. Headline items:
- This sandbox build was verified against a synthetic dataset and a mocked LDAP server, not
  a live Active Directory lab — see `scripts/setup_lab.md` to validate `collect` against a
  real (isolated, authorized) domain controller before relying on it operationally.
- ACL parsing depends on `impacket`'s `ldaptypes` module; some less-common ACE subtypes
  (callback ACEs, conditional ACEs) are not specifically handled and will be skipped rather
  than misreported.
- Risk scores are a documented heuristic, not a standardized metric — see
  `docs/risk_scoring.md`. They are explicitly **not** CVSS scores.

## Future improvements

- GPO-applied-settings analysis (currently only `gPLink` presence is collected).
- A JSON-based plugin architecture for custom detectors (interfaces are already in
  `detectors/base.py`; a loader is not yet implemented).
- Incremental/cached collection reusing `storage/database.py`'s existing diffing.
- A proper `MultiDiGraph` instead of the current `DiGraph` + `relations` list, once a
  NetworkX version with first-class multi-edge path algorithms simplifies that migration.

## License

MIT — see `LICENSE`. This does not grant authorization to assess any domain; you are
responsible for obtaining that separately.
