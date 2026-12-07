# Demonstration Video Script (~4–5 minutes)

**Audience:** a red-team/pentest hiring manager or technical reviewer skimming a portfolio.

---

**[0:00–0:20] Cold open — the problem]**
> "Most Active Directory compromises aren't zero-days. They're three or four individually
> boring misconfigurations chained together — a help-desk group with the wrong ACL, an old
> service account, a forgotten delegation setting. ADPathFinder finds those chains
> automatically, and shows its work for every single hop."

Show the architecture diagram from `docs/architecture.md` on screen for 5 seconds.

**[0:20–1:00] Collection**
> "It starts with read-only LDAP enumeration — no writes, no credential dumping, ever."

Run on screen:
```
adpathfinder collect --domain lab.local --server 10.0.0.5 --username auditor --auth ldap
```
Narrate: password prompt (never passed as a CLI arg), progress log, final summary line
("Collected 42 users, 11 groups, 6 computers").

**[1:00–1:45] Detection**
```
adpathfinder analyze --input ./data/domain.json
```
Point at the Rich table output. Call out one Critical finding (the GenericAll-on-Domain-
Admins one from the sample dataset) and read its one-line title aloud. Mention: "every
finding here carries the exact ACE or attribute that triggered it — nothing is inferred."

**[1:45–2:45] The graph and the path — the centerpiece**
```
adpathfinder graph --input ./data/domain.json --output ./reports/graph.html
adpathfinder paths --input ./data/domain.json --source jsmith --target "Domain Admins"
```
Open the PyVis HTML graph, zoom into the Domain Admins node and its in-edges. Then show the
`paths` CLI output: the ranked path, the risk score, the plain-language explanation line.
> "This is the output that actually matters in an engagement: not 'here are 40 findings,'
> but 'here is the three-hop route from an ordinary employee account to Domain Admins, and
> here's the exact evidence for each hop.'"

**[2:45–3:30] Reporting**
```
adpathfinder report --input ./data/domain.json --format html --source jsmith
```
Scroll through the generated HTML report: executive summary stat cards, the attack path
section, a findings card with its severity/confidence badges and remediation text, and the
"Assessment Limitations" section at the bottom.
> "This is built to hand to a client as-is — including an explicit limitations section, so
> nobody mistakes a structural finding for a proven exploit."

**[3:30–4:10] Testing & engineering discipline**
Show `pytest --cov=adpathfinder` running (or the coverage summary) and briefly scroll
`tests/unit/test_risk_engine.py`.
> "Every detector has positive and negative test cases — so a disabled account with an SPN
> doesn't get flagged just because it has an SPN. The risk-scoring formula itself caught a
> real bug during development: an earlier version scored a longer attack path higher than
> an equivalent shorter one, purely because of how the weights summed. The test suite caught
> it before it shipped."

**[4:10–4:40] Scope & safety**
> "Everything here is read-only and designed for authorized assessments or isolated labs —
> there's a scope guard that blocks the tool from accidentally enumerating the wrong domain,
> and the architecture physically has no code path that writes to the directory."

**[4:40–5:00] Close**
> "Full source, docs, and a synthetic test dataset with known, documented misconfigurations
> are in the repo — linked below."

---

## B-roll / screenshots to capture separately
- `examples/sample_domain.json` open in an editor, annotated with arrows pointing at the
  deliberately-planted misconfigurations.
- `docs/risk_scoring.md` formula block.
- The Mermaid architecture diagram rendered (GitHub renders Mermaid natively in README.md).
