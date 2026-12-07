# Detection Logic

For each detector: what it checks, which LDAP attributes it reads, and its known
false-positive scenarios. Updated 2026-11 after a principal-security-engineer-level
architecture and detection-accuracy review — see the "2026-11 review" notes throughout for
what changed and why.

## `acl_detector.py` — Dangerous ACL permissions

**Checks:** Parses each object's `nTSecurityDescriptor` DACL (via
`permissions_collector.parse_security_descriptor`) for ALLOW rights granting `GenericAll`,
`GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns` (object ownership), `User-Force-Change-
Password`, or the DCSync permission pair (`DS-Replication-Get-Changes` +
`DS-Replication-Get-Changes-All` held together by the same trustee). Now includes the
**domain root object itself** in the set of objects checked — see the DCSync note below.

**Attributes:** `nTSecurityDescriptor` (binary, parsed via `impacket.ldap.ldaptypes`), read
on every user/group/computer **and the domain root (NC head) object**.

**2026-11 review fixes:**
- **DCSync was previously checked within a single ACE's rights, and against whatever
  arbitrary object happened to carry it.** In real AD, `DS-Replication-Get-Changes` and
  `DS-Replication-Get-Changes-All` are each granted via their own separate ACE, and the
  right is granted on the **domain root**, not an arbitrary group. The old code would
  almost never actually fire (a false negative), and even when it did, scored the finding
  against the wrong object. `permissions_collector.parse_security_descriptor` now
  aggregates each trustee's rights across all of their ACEs on one object before this
  detector ever sees them, `models.ADDomain` now has its own `acl` field, and
  `ldap_collector`/`domain_collector` now actually collect and parse it.
- **`Owns` (ownership) was never parsed at all before this review** — an object's owner has
  an always-present, implicit right to rewrite the DACL regardless of what the DACL
  currently says, which is just as dangerous as an explicit `WriteDacl` ACE, but no code
  path extracted the owner SID from the security descriptor. It now does.
- **`User-Force-Change-Password` was parsed into raw ACE rights but then silently dropped**
  by every downstream consumer (not in this detector's severity config, not mapped to a
  graph edge) — one of the most directly exploitable AD primitives (reset a target's
  password with zero further steps) was effectively invisible. Now wired through end to end.
- **Property-write ACEs (`GenericWrite`) are now scope-aware.** An ACE scoped to a single,
  often-harmless attribute (e.g. write access to just `description`) via an OBJECT ACE's
  ObjectType GUID no longer collapses into the same `GenericWrite` finding as a genuinely
  unscoped write-all-properties right — it's only still flagged when the scoped attribute is
  itself security-relevant (`member`, `servicePrincipalName`,
  `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-KeyCredentialLink`). This removes a real
  false-positive source; see `permissions_collector.py`'s module docstring for the full list
  of scoped attributes still treated as dangerous.
- **Explicit DENY ACEs are now parsed and subtracted per-trustee** from that trustee's ALLOW
  rights on the same object (previously silently skipped entirely) — see
  `docs/limitations.md` for the ordering assumption this simplification makes.

**False positives:** Default-privileged principals (SYSTEM, Administrators, Domain/
Enterprise Admins) are excluded — see `DEFAULT_PRIVILEGED_PRINCIPALS`, now applied
identically in both the findings detector and the graph builder (`graph/relationships.py`)
so the two views of the data never disagree. An environment with additional legitimate
broad-rights holders (a PAM/PIM service account, a backup agent's service account) will
need those added to that exclusion list to avoid noise.

## `kerberoast_detector.py` — Kerberoasting / AS-REP roasting exposure

**Checks (Kerberoast):** Account is enabled AND has ≥1 `servicePrincipalName` value.
**Checks (AS-REP):** `userAccountControl` has the `DONT_REQUIRE_PREAUTH` bit (`0x400000`) set.

**Attributes:** `servicePrincipalName`, `userAccountControl`, `adminCount` (used only to
raise severity to Critical when the exposed account is also privileged).

**False positives:** Disabled accounts with stale SPNs are excluded by default
(`ignore_disabled_accounts: true`) — in a default AD configuration, a disabled account's
ticket cannot actually be requested in a way that's useful to an attacker. Set this to
`false` if your environment doesn't enforce account-disable checks at the KDC level (rare,
and generally itself a finding).

## `delegation_detector.py` — Insecure Kerberos delegation

**Checks (unconstrained):** `userAccountControl` has `TRUSTED_FOR_DELEGATION` (`0x80000`)
set, excluding domain controllers by default.
**Checks (constrained):** `msDS-AllowedToDelegateTo` is non-empty; severity raised to High
if `TRUSTED_TO_AUTH_FOR_DELEGATION` (`0x1000000`, protocol transition) is also set.
**Checks (RBCD):** `msDS-AllowedToActOnBehalfOfOtherIdentity` is non-empty on a computer
object.

**Attributes:** `userAccountControl`, `msDS-AllowedToDelegateTo`,
`msDS-AllowedToActOnBehalfOfOtherIdentity`.

**False positives:** Domain controllers always have unconstrained delegation and must be
excluded (`exclude_domain_controllers: true`, the default) or every assessment report would
open with N "Critical" findings that are just how AD works. Legitimate constrained
delegation for a known application tier (e.g., a web front-end delegating to a SQL back-end)
will still fire — that's intentional, since the finding is "this delegation relationship
exists and should be reviewed," not "this delegation relationship is wrong."

## `privilege_detector.py` — Privileged group membership, inactive accounts & hidden admins

**Checks (membership):** Group is in the configured `privileged_groups` list (or otherwise
flagged `is_privileged`) and has more than 5 direct members.
**Checks (inactive):** Account is enabled, holds privileged membership or `adminCount=1`,
and `lastLogonTimestamp` is either absent or older than the configured threshold
(default 90 days).
**Checks (hidden primary group — added 2026-11):** A principal's `primaryGroupID` resolves
(by matching the RID — the final segment of a SID — against each group's SID) to a
privileged group, but that principal's DN is **not** in that group's own `member`
attribute.

**Why this matters:** AD has two independent, fully-effective group-membership mechanisms —
the `member`/`memberOf` attribute pair, and `primaryGroupID`. Setting a low-privileged
user's `primaryGroupID` to 512 (Domain Admins) makes them a real, functioning Domain Admin
immediately, with **no change at all** to the `member`/`memberOf` attributes — meaning any
tool, audit, or "Effective Members" report that only reads those attributes sees nothing.
This is a well-known technique for establishing a stealthy backdoor administrator, and
before this review, ADPathFinder itself was one of the tools that would have missed it
(the attribute was collected but never used in the graph or in a finding).

**Attributes:** `member` (group), `memberOf`, `adminCount`, `lastLogonTimestamp`,
`primaryGroupID`, and the resolved group's `objectSid`.

**False positives:** `lastLogonTimestamp` is a *replicated* attribute updated only roughly
every 9–14 days by default (to limit replication traffic) — see `docs/methodology.md`'s note
on this. Cross-check against a specific DC's non-replicated `lastLogon` before treating an
inactive-account finding as confirmed.

## `service_account_detector.py` — Risky service accounts

**Checks:** Account has ≥1 SPN (i.e., functions as a service account) and exhibits at least
one additional risk factor: privileged membership, a password not rotated in >365 days, a
missing/never-recorded `pwdLastSet`, or an unusually broad SPN footprint (>3 SPNs on one
identity).

**Attributes:** `servicePrincipalName`, `pwdLastSet`, `memberOf`, `adminCount`.

**False positives:** Group Managed Service Accounts (gMSAs) rotate their own password
automatically and don't update `pwdLastSet` the way a human-managed account does — an
environment using gMSAs extensively should expect (and can generally disregard) a
"password not rotated" risk factor on those specific accounts, since the real control
(automatic rotation) isn't visible in this attribute. A future detector enhancement would
check `objectClass=msDS-GroupManagedServiceAccount` to suppress this specific sub-case
automatically (tracked in `docs/limitations.md`).
