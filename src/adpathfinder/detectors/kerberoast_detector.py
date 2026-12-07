"""Kerberoastable / AS-REP-roastable account indicator detection
(spec Module B items 9-10).

Important scope note: this module performs **metadata analysis only**.
It never requests a TGS ticket, never requests an AS-REP, and never
attempts to crack or capture a hash. It simply flags accounts whose
directory attributes make them *theoretically* susceptible to those
well-known offline attacks, so a defender can prioritize remediation
(disable unused SPNs, enforce AES-only Kerberos, require pre-auth).
"""
from __future__ import annotations

from ..models import Confidence, Finding, Severity
from .base import Detector, make_finding_id


class KerberoastDetector(Detector):
    name = "kerberoast_detector"

    def run(self, snapshot, rules: dict) -> list[Finding]:
        findings: list[Finding] = []
        kerb_cfg = rules.get("kerberoast", {})
        asrep_cfg = rules.get("asrep_roast", {})

        if kerb_cfg.get("enabled", True):
            ignore_disabled = kerb_cfg.get("ignore_disabled_accounts", True)
            for user in snapshot.users:
                if not user.service_principal_names:
                    continue
                if ignore_disabled and not user.enabled:
                    continue

                is_privileged = bool(user.admin_count) or any(
                    "admin" in g.lower() for g in user.member_of
                )
                severity = Severity.CRITICAL if is_privileged else Severity(
                    kerb_cfg.get("severity_base", "High")
                )

                findings.append(
                    Finding(
                        finding_id=make_finding_id(self.name, user.distinguished_name, "kerberoast"),
                        title=f"Kerberoastable service account: {user.sam_account_name}",
                        affected_object=user.distinguished_name,
                        affected_object_name=user.sam_account_name,
                        detector=self.name,
                        detection_logic=(
                            "Account is enabled and has one or more servicePrincipalName "
                            "values, meaning any authenticated domain user can request a "
                            "service ticket for it and attempt an offline password-cracking "
                            "attack against the ticket's encrypted portion."
                        ),
                        supporting_attributes=["servicePrincipalName", "userAccountControl", "adminCount"],
                        evidence=[f"SPNs: {', '.join(user.service_principal_names)}"],
                        severity=severity,
                        confidence=Confidence.CONFIRMED,
                        cwe_reference="CWE-521",
                        security_impact=(
                            "If this account's password is weak, an attacker who can "
                            "authenticate to the domain (even as a low-privileged user) "
                            "can obtain a crackable credential for this account entirely "
                            "offline, with no further directory access needed."
                            + (" This account appears to hold elevated privileges, which "
                               "substantially raises the impact of compromise." if is_privileged else "")
                        ),
                        remediation=(
                            "Use a long, randomly generated password (25+ characters) or a "
                            "Group Managed Service Account (gMSA) instead. Enforce AES "
                            "Kerberos encryption for this account and remove unused SPNs."
                        ),
                    )
                )

        if asrep_cfg.get("enabled", True):
            for user in snapshot.users:
                if not user.does_not_require_preauth or not user.enabled:
                    continue
                findings.append(
                    Finding(
                        finding_id=make_finding_id(self.name, user.distinguished_name, "asrep"),
                        title=f"AS-REP roastable account: {user.sam_account_name}",
                        affected_object=user.distinguished_name,
                        affected_object_name=user.sam_account_name,
                        detector=self.name,
                        detection_logic=(
                            "userAccountControl has the DONT_REQUIRE_PREAUTH flag set, "
                            "meaning Kerberos pre-authentication is disabled for this "
                            "account — an AS-REP can be requested for it without any "
                            "credentials at all."
                        ),
                        supporting_attributes=["userAccountControl"],
                        evidence=["UAC flag DONT_REQUIRE_PREAUTH (0x400000) is set"],
                        severity=Severity(asrep_cfg.get("severity_base", "High")),
                        confidence=Confidence.CONFIRMED,
                        cwe_reference="CWE-521",
                        security_impact=(
                            "An attacker with network access to a domain controller, but no "
                            "valid domain credentials at all, can request an AS-REP for this "
                            "account and attempt to crack its password offline."
                        ),
                        remediation=(
                            "Re-enable Kerberos pre-authentication for this account unless "
                            "there is a specific, documented, and monitored reason it is "
                            "disabled (legacy application compatibility, for example)."
                        ),
                    )
                )

        return findings
