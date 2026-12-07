# Methodology

## Assessment workflow

1. **Scope confirmation.** Set `scope.authorized_domain` in `config/settings.yaml` before
   running `collect`. This is a guard rail against accidental scope creep, not a substitute
   for a signed rules-of-engagement document — obtain explicit written authorization before
   running this tool against any domain you do not personally own.
2. **Collection.** `adpathfinder collect` performs read-only LDAP enumeration. It requires
   only a standard authenticated domain account — no elevated privileges are needed to read
   the attributes this tool collects (this mirrors what any domain user can already see by
   default in most AD environments, which is itself a key point many of the findings make).
3. **Detection.** `adpathfinder analyze` runs every detector in `detectors/registry.py`
   against the collected snapshot. Each detector is independent and documents its own
   detection logic inline (see `docs/detection_logic.md`).
4. **Graph construction & path analysis.** `adpathfinder graph` / `adpathfinder paths` build
   the relationship graph and compute ranked attack paths from a chosen starting identity
   (typically a representative low-privileged user — e.g., a new-hire account or a
   general-purpose service account) to high-value targets (Domain Admins, Enterprise Admins,
   domain controllers).
5. **Reporting.** `adpathfinder report` combines findings and paths into a client-ready
   document.
6. **Manual validation.** Every finding and path should be spot-checked manually before
   being presented as a confirmed issue — this tool is an analysis accelerant, not a
   replacement for the assessor's judgment (see `docs/limitations.md`).

## Evidence standard

A finding is only produced when the underlying directory attribute was actually observed —
every `Finding` carries a `supporting_attributes` list (the literal LDAP attribute names
read) and an `evidence` list (the specific values that triggered the detection). Nothing in
the detection layer infers an attribute's value from absence of data; a missing attribute
either means "not applicable" (most detectors simply don't fire) or is explicitly logged as
a collection note (e.g., an object the collecting account couldn't read).

## Confidence levels

| Confidence | Meaning | Example |
|---|---|---|
| `Confirmed` | Directly observed in a single directory attribute/ACE | An ACE granting `GenericAll` |
| `Likely` | Strong indicator requiring minor inference (e.g., a missing timestamp treated as "never logged on") | Inactive-account detection when `lastLogonTimestamp` was never replicated |
| `Possible` | Heuristic correlation that should be manually verified | (Reserved for future, more speculative detectors — none of the current Module B detectors use this level, by design) |

## False-positive scenarios

Documented explicitly per detector in `docs/detection_logic.md`; the recurring patterns
across detectors are:

- **Default/break-glass accounts.** `DEFAULT_PRIVILEGED_PRINCIPALS` in `acl_detector.py`
  excludes well-known SIDs (`SYSTEM`, `Administrators`, `Domain Admins`, `Enterprise Admins`)
  from ACL findings, since those principals legitimately hold broad rights by design. An
  environment with additional, locally-defined "break-glass" accounts should extend this
  list via `config/detection_rules.yaml` or a future custom-exclusions config (see
  `docs/limitations.md`).
- **Disabled accounts.** Kerberoast detection ignores disabled accounts by default
  (`ignore_disabled_accounts: true`) since a disabled account's SPN cannot actually be
  ticketed against in a default configuration.
- **Domain controllers and unconstrained delegation.** DCs inherently need this flag to
  function; `exclude_domain_controllers: true` prevents every DC from generating a Critical
  finding that would drown out genuinely actionable ones.
- **Replicated attribute lag.** `lastLogonTimestamp` is not real-time-replicated across DCs
  (by design, to reduce replication traffic) and can be up to ~14 days stale even for an
  active account — the inactivity threshold (default 90 days) is set well above that margin,
  but a borderline finding should always be cross-checked against a specific DC's
  `lastLogon` (non-replicated, always current) before action is taken.
