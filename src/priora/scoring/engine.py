"""Règle de priorité appliquée à chaque Finding, avec une raison lisible."""

from __future__ import annotations

from dataclasses import dataclass

from priora.models import Finding, Priority
from priora.scoring.policy import Policy
from priora.texts import t


@dataclass(frozen=True)
class Decision:
    priority: Priority       # priorité finale (après rehausse éventuelle)
    base_priority: Priority  # priorité intrinsèque de la vulnérabilité
    reason: str
    bumped: bool = False


def severity_from_cvss(cvss: float | None) -> str:
    """Sévérité qualitative CVSS v3 (utilisée si le scanner n'en donne pas)."""
    if cvss is None:
        return ""
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0:
        return "Low"
    return "None"


def fmt_cvss(value: float | None) -> str:
    return "?" if value is None else f"{value:.1f}"


def fmt_epss(value: float | None) -> str:
    if value is None:
        return t("reason.epss_unknown_value")
    if 0 < value < 0.01:
        return "<0.01"
    if value > 0.99:
        return ">0.99"
    return f"{value:.2f}"


def _ge(value: float | None, threshold: float) -> bool:
    return value is not None and value >= threshold


def base_priority(finding: Finding, policy: Policy) -> tuple[Priority, str]:
    """Priorité intrinsèque (sans tenir compte de l'hôte) et sa raison."""
    rules = policy.rules
    cvss, epss = finding.cvss_score, finding.epss

    if not finding.cve:
        severity = finding.scanner_severity.strip() or severity_from_cvss(cvss)
        reason = t("reason.no_cve", severity=severity or "?", cvss=fmt_cvss(cvss))
        if severity.lower() in rules.high.no_cve_severities:
            return Priority.HIGH, reason
        if severity.lower() in rules.medium.no_cve_severities:
            return Priority.MEDIUM, reason
        return Priority.LOW, reason

    if rules.urgent.in_kev and finding.in_kev:
        date_added = finding.kev_date_added.isoformat() if finding.kev_date_added else "?"
        reason = t("reason.kev", date=date_added)
        if finding.kev_ransomware:
            reason += t("reason.kev_ransomware")
        return Priority.URGENT, reason

    high, medium = rules.high, rules.medium
    if _ge(cvss, high.cvss_min) and _ge(epss, high.epss_min):
        return Priority.HIGH, t("reason.cvss_epss", cvss=fmt_cvss(cvss), epss=fmt_epss(epss))
    medium_cvss, medium_epss = _ge(cvss, medium.cvss_min), _ge(epss, medium.epss_min)
    if medium_cvss and medium_epss:
        return Priority.MEDIUM, t("reason.cvss_epss", cvss=fmt_cvss(cvss), epss=fmt_epss(epss))
    if medium_cvss:
        return Priority.MEDIUM, t("reason.cvss_only", cvss=fmt_cvss(cvss), epss=fmt_epss(epss))
    if medium_epss:
        return Priority.MEDIUM, t("reason.epss_only", cvss=fmt_cvss(cvss), epss=fmt_epss(epss))
    return Priority.LOW, t("reason.below", cvss=fmt_cvss(cvss), epss=fmt_epss(epss))


def classify(finding: Finding, policy: Policy, criticality: int | None = None) -> Decision:
    """Applique la règle complète : priorité intrinsèque puis criticité de l'hôte."""
    crit = criticality if criticality is not None else policy.criticality.default
    base, reason = base_priority(finding, policy)
    final = base
    if crit >= policy.criticality.bump_at and policy.criticality.bump_levels > 0:
        final = base.bumped(policy.criticality.bump_levels)
    bumped = final != base
    if bumped:
        reason += t("reason.bump", criticality=crit, levels=int(final) - int(base))
    return Decision(priority=final, base_priority=base, reason=reason, bumped=bumped)
