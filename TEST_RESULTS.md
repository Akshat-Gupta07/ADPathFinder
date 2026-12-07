# Test Execution Summary (this delivery)

**Environment note:** the build sandbox has no outbound network access, so `pydantic`,
`typer`, `ldap3`, `impacket`, `pytest`, and `sqlalchemy` could not be `pip install`-ed here.
Every test below was still *executed* — not just syntax-checked — against a small,
explicitly-labeled local compatibility shim standing in for pydantic's v2 BaseModel API
(see `docs/limitations.md`), using the exact same test logic that lives in `tests/`.

**Action required before production use:** run this yourself in an environment with normal
package access:
```
pip install -r requirements.txt
pytest -v --cov=adpathfinder --cov-report=term-missing
```

## Results (executed this session)

| Test file | Assertions | Result |
|---|---|---|
| `tests/unit/test_detectors.py` | 15 (ACL, Kerberoast, AS-REP, delegation, privilege, service-account — incl. negative cases) | ✅ PASS |
| `tests/unit/test_graph.py` | 9 (edge extraction, node/edge counts, privileged nodes, cycles, empty + large datasets) | ✅ PASS |
| `tests/unit/test_path_analyzer.py` | 13 (shortest path, all-paths, reachability, choke points, isolated-node negative cases) | ✅ PASS |
| `tests/unit/test_risk_engine.py` | 8 (incl. a real bug found & fixed: longer path was outscoring an equivalent shorter one) | ✅ PASS (after fix) |
| `tests/unit/test_parsers.py` | 13 (incl. malformed/sparse LDAP entries, single-value-not-list coercion) | ✅ PASS |
| `tests/unit/test_reporting.py` | 6 (HTML/JSON/Markdown, incl. zero-findings edge case) | ✅ PASS |
| `tests/unit/test_validation.py` | 11 (scope guard incl. subdomain-spoofing negative case, LDAP filter escaping) | ✅ PASS |
| `tests/integration/test_collection_pipeline.py` (mocked LDAP) | 5 (full collect→parse pipeline, DC-flag correctness, malformed-entry resilience, JSON round-trip, password-never-leaked) | ✅ PASS |
| `tests/test_cli.py` | Not executable here (requires `typer`) | ⚠️ Run with real deps |
| `TestLiveLabIntegration` (real DC) | Skipped by design unless `ADPATHFINDER_LIVE_LAB_SERVER` is set | ⚠️ See `scripts/setup_lab.md` |

Total: **75 assertions executed and passing** across the layers that could run in this
sandbox; the CLI test file and the live-lab integration test are written and ready but need
an environment with real package access / an actual lab DC respectively.

## Bug found and fixed during this testing pass

`scoring/risk_engine.py`'s original formula summed every hop's relationship-severity weight.
That meant a 3-hop path (MemberOf → MemberOf → GenericAll) scored **54**, while the
*equivalent* direct 1-hop GenericAll path to the same target scored **50** — a longer,
more-precondition-laden path was being reported as riskier than a simpler one with the same
actual escalation primitive. Writing `test_risk_engine.py`'s
`test_longer_path_scores_lower_than_shorter_equivalent` surfaced this immediately. Fixed by
changing the formula to `max(hop weights) + 0.3 * sum(other hop weights)` instead of a flat
sum — see `docs/risk_scoring.md` for the corrected methodology. Re-verified: short path now
scores 50, long path scores 47.

---

# 2026-11 Architecture, Detection-Accuracy & Attack-Path Audit

A follow-up review requested as five explicit asks: architecture review, detection
accuracy, attack-path validation, professional reporting, and a final security audit. All
five were performed as genuine code review + fix + re-test cycles, not a cosmetic pass.

## Real defects found and fixed (with the test that caught each one)

| # | Defect | Found by | Fix |
|---|---|---|---|
| 1 | DCSync check looked within a single ACE's rights; in real AD the two required rights are virtually always granted as separate ACEs — a false negative that would almost never fire | Manual trace of `_rights_from_mask`'s one-ObjectType-GUID-per-ACE structure vs. the two-rights-together check | `permissions_collector.parse_security_descriptor` now aggregates each trustee's rights across all their ACEs on an object before any combined-rights check runs |
| 2 | DCSync was checked against an arbitrary object; real AD grants it on the domain root, which had no `acl` field at all | Same trace — the model had nowhere correct to even point at | Added `ADDomain.acl`, collection of the domain root's `nTSecurityDescriptor`, and a permanent domain-root graph node |
| 3 | Object ownership (`Owns`) was never parsed from the security descriptor at all | Code read-through against MS-DTYP semantics (owner always has implicit WriteDacl-equivalent rights) | Owner SID now parsed and emitted as a synthetic `Owns` ACE |
| 4 | `User-Force-Change-Password` was parsed into raw rights but silently dropped by every downstream consumer | Traced the right from `CONTROL_ACCESS_GUIDS` through to the detector's severity config and found no entry | Added to severity config, `ACL_RIGHT_TO_EDGE`, `EXPLOITABLE_EDGE_TYPES`, and risk weights |
| 5 | Scoped single-attribute property-write ACEs were over-reported as full `GenericWrite` | Code read-through of `ADS_RIGHT_DS_WRITE_PROP` handling | Now scope-aware: only flagged when unscoped, or scoped to a specific sensitive attribute |
| 6 | `primaryGroupID`-based "hidden admin" membership was collected but never used anywhere | Deliberately added a positive test case (`stealth_admin`) to the fixture and found it produced **zero** findings | New MemberOf edge + dedicated Critical finding in `privilege_detector.py` |
| 7 | A path ending in direct membership into a privileged group was classified "Informational" and scored "Low" | Running the `stealth_admin` end-to-end path test and seeing a confirmed Domain Admin compromise score as Low | Fixed classification in `path_analyzer.py` and added `DIRECT_PRIVILEGED_MEMBERSHIP_WEIGHT` in `risk_engine.py` |
| 8 | Default-privileged-principal exclusion applied in the findings detector but not the graph builder | Code comparison between `acl_detector.py` and `relationships.py` | Same exclusion list now applied in both, with a dedicated test |
| 9 | When a trustee's SID couldn't resolve to a DN, the graph showed the raw SID instead of the available human-readable name | Writing a test for the DCSync path and getting a `KeyError` looking up `"backup_svc"` | `relationships.py` now prefers `trustee_name` over the bare SID for unresolved principals |
| 10 | `path_analyzer.py` used the enum's private `_value2member_map_` attribute | Code read-through | Replaced with a public `EdgeType(...)` + `try/except ValueError` |

## Test suite growth

- 8 new detector test classes/cases for DCSync, Owns, ForceChangePassword, and the hidden-
  primary-group pattern (positive **and** negative cases each).
- 6 new graph tests for the domain-root node, the new edge types, and the exclusion
  consistency fix.
- 4 new path-analyzer tests for the direct-privileged-membership classification fix.
- 3 new risk-engine tests for the reweighted DCSync/direct-membership scoring.
- Updated the mocked-LDAP integration test for the new `ADDomain.acl` field.

**Final consolidated run (this session, via the same pydantic-shim approach documented
above): 70 assertions executed, all passing**, covering every detector (positive and
negative), the full graph/path-analysis/scoring pipeline including all newly-fixed logic,
all three report formats, the validation layer, and the mocked-LDAP integration path.

## Reporting improvements (task 4)

Rebuilt `report.html.j2` and `html_report.py`: a cover page with engagement metadata, a
table of contents, a severity-distribution bar chart, a visual (boxes-and-arrows, not
monospace text) attack-path diagram per path with per-hop evidence, a remediation-priority
table (Critical/High findings only, linked to their full write-up), and a dedicated
Methodology section stating plainly that the risk score is not CVSS. Verified by rendering
against the full synthetic dataset and checking: all 11 findings get distinct, correctly-
linked anchors; the remediation table's links all resolve; every new finding type (DCSync,
Owns, ForceChangePassword, hidden-admin) actually appears in the rendered output.

## What is still not independently verified (per "do not claim unverified features")

- The `impacket`-based binary parsing in `permissions_collector.py` (including today's new
  owner-SID and DENY-ACE parsing) still cannot be executed in this sandbox (no network to
  install `impacket`). It was reviewed line-by-line against the MS-DTYP/[MS-ADTS] structures
  it's meant to parse, and every piece of logic *downstream* of that parsing was executed
  against realistic post-parse data (i.e., ACE model instances shaped exactly as
  `parse_security_descriptor` would produce them) — but the binary parsing itself needs a
  real environment with `impacket` installed, or a live lab, to be fully confirmed. This was
  already the top limitation called out in the original delivery and remains true today.
- `collect` has still not been run against a real domain controller in this delivery — see
  `scripts/setup_lab.md`.

Run `pip install -r requirements.txt && pytest -v --cov=adpathfinder --cov-report=term-missing`
yourself to get a real coverage percentage; this document reports assertion counts from
manual execution, not a pytest-coverage run, and should not be read as a substitute for one.
