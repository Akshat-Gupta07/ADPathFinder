# Risk Scoring Methodology

**This is not CVSS.** CVSS scores a specific, named vulnerability using a standardized,
published formula maintained by FIRST.org. ADPathFinder's score is a derived-attack-path
heuristic — it scores a *chain of relationships*, which CVSS has no vector for at all. Do
not report an ADPathFinder score as if it were a CVSS score in a deliverable; call it what
the tool calls it ("ADPathFinder risk score") and explain the methodology (this document)
alongside it.

## Formula

```
primary        = max(relationship_severity_weight(hop) for hop in path)
corroborating  = sum(relationship_severity_weight(hop) for hop in path) - primary
raw_score      = destination_privilege_base
                 + primary
                 + 0.3 * corroborating
                 - PATH_LENGTH_PENALTY_PER_HOP * (len(path) - 1)
score          = clamp(raw_score, 0, 100) * confidence_multiplier(min confidence across hops)
```

- `destination_privilege_base` = 20 if the path's destination is a privileged group/DC,
  else 0. Reaching a non-privileged object at all contributes nothing extra on its own.
- `relationship_severity_weight` — see `RELATIONSHIP_SEVERITY_WEIGHT` in `risk_engine.py`:
  `GenericAll`/`DCSync` = 30, `GenericWrite`/`WriteDacl` = 22, `WriteOwner`/`Owns` = 20,
  `AdminTo` = 25, delegation-abuse edges = 15–20, `MemberOf` = 5 (structural, low on its own).
- **Why `max` + partial `sum` instead of a flat sum:** a path's danger is driven primarily
  by its single most dangerous relationship — a path with one `GenericAll` hop and three
  incidental `MemberOf` hops shouldn't outscore a direct one-hop `GenericAll` just because it
  passed through more groups along the way. Each additional corroborating relationship still
  adds *some* signal (it's additional confirmed capability), so it isn't ignored — it's
  discounted to 30% weight.
- `PATH_LENGTH_PENALTY_PER_HOP` = 3 per additional hop beyond the first — every extra hop is
  an extra precondition that has to hold simultaneously for the path to actually work, so
  longer paths are penalized, not rewarded, all else equal.
- `confidence_multiplier`: Confirmed = 1.0, Likely = 0.8, Possible = 0.6 — applied using the
  *lowest*-confidence hop in the path, since a chain is only as strong as its weakest link.

## Severity buckets

| Score range | Severity |
|---|---|
| ≥ 85 | Critical |
| ≥ 65 | High |
| ≥ 40 | Medium |
| ≥ 15 | Low |
| < 15 | Informational |

These thresholds are a starting point tuned against the synthetic dataset in
`examples/sample_domain.json`, not a universal standard — an engagement with unusually high
baseline privilege sprawl may warrant retuning `SEVERITY_THRESHOLDS` so the top bucket stays
meaningful (if everything is Critical, nothing is).

## Direct privileged membership (2026-11 addition)

A `MemberOf` hop is normally weighted low (5) because ordinary group membership is
structural — it explains reachability but doesn't itself grant privilege. That assumption
breaks when the `MemberOf` hop's own target is a **privileged** group: membership in
Domain Admins (however it was established — including via `primaryGroupID`, which bypasses
`member`/`memberOf` entirely) is not a stepping stone requiring further exploitation, it is
the full compromise, already realized. The review that added this weighting found the
original formula scoring a confirmed, fully-realized Domain Admin compromise as "Low"
severity — a materially misleading result for a report. `DIRECT_PRIVILEGED_MEMBERSHIP_WEIGHT`
(65) is now used instead of the flat MemberOf weight whenever a hop's target is privileged,
combined with the 20-point destination base this reaches the Critical threshold on its own
for a direct one-hop case. `DCSync` was re-weighted to the same ceiling (65, up from 30) for
the same reason — it yields an immediate, domain-wide credential dump in one action against
the domain root, a categorically larger blast radius than a single-object `GenericAll`.

`path_analyzer.py`'s informational-vs-confirmed classification was fixed to match: a path is
now treated as confirmed/exploitable (not merely informational/structural) when its final
hop is direct `MemberOf` membership into a privileged destination, in addition to the
existing rule (any hop's edge type is in `EXPLOITABLE_EDGE_TYPES`).

## Validated behavior (see `tests/unit/test_risk_engine.py`)

- A direct `GenericAll` hop onto a privileged target scores higher than the same relationship
  reached via two extra incidental `MemberOf` hops — length is a cost, not a bonus.
- Lower-confidence hops reduce the score monotonically.
- Scores are always clamped to `[0, 100]`, regardless of how many hops or how severe the
  relationship weights involved.
- A path with no hops scores exactly 0 / Informational (degenerate input, not an error).
