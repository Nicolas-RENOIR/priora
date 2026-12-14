"""Rapport HTML autonome : un seul fichier, sans dépendance externe, imprimable."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
from jinja2 import Environment, FileSystemLoader, select_autoescape

from priora import __version__
from priora.models import Priority
from priora.report import ReportFormat, register_report
from priora.scoring.compare import compare_scans, default_pair, scan_catalog, summarize
from priora.scoring.engine import fmt_epss
from priora.texts import t

TEMPLATES = Path(__file__).with_name("templates")

#: codes de gravité usuels : rouge, orange, jaune, bleu. Palette validée (écarts
#: suffisants y compris pour les daltoniens) ; le jaune contraste peu sur fond blanc,
#: d'où un libellé toujours affiché à côté de la couleur.
PRIORITY_COLORS = {
    Priority.URGENT: "#a61b1b",
    Priority.HIGH: "#dd5b0b",
    Priority.MEDIUM: "#e6ab02",
    Priority.LOW: "#3b7ddd",
}


def _fmt_date(value) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    if isinstance(value, pd.Timestamp):
        value = value.to_pydatetime()
    if isinstance(value, datetime):
        return value.strftime("%d/%m/%Y")
    return value.strftime("%d/%m/%Y")


def _fmt_num(value, digits: int = 1) -> str:
    if value is None or pd.isna(value):
        return "–"
    return f"{value:.{digits}f}"


def top_vulnerabilities(findings: pd.DataFrame, limit: int = 20) -> pd.DataFrame:
    """Agrège les findings par CVE (ou contrôle sans CVE), tous hôtes confondus."""
    if findings.empty:
        return findings
    ordered = findings.sort_values(["priority_level", "base_level", "epss", "cvss"],
                                   ascending=False, na_position="last")
    grouped = ordered.groupby("key", sort=False).agg(
        priority_level=("priority_level", "max"), base_level=("base_level", "max"),
        cve=("cve", "first"), title=("title", "first"), reason=("reason", "first"),
        in_kev=("in_kev", "max"), epss=("epss", "max"), cvss=("cvss", "max"),
        n_hosts=("host", "nunique"),
    ).reset_index()
    grouped = grouped.sort_values(
        ["priority_level", "base_level", "n_hosts", "epss", "cvss"], ascending=False,
        na_position="last")
    return grouped.head(limit)


def build_context(analysis, organization: str = "", top_hosts: int = 10, top_vulns: int = 20,
                  max_urgent: int = 40, fictitious: bool = False) -> dict:
    """``fictitious`` : rapport tiré du jeu d'exemple, signalé en tête du document."""
    policy = analysis.policy
    dets, findings, hosts = analysis.detections, analysis.findings, analysis.hosts
    counts = analysis.priority_counts if len(dets) else {p.key: 0 for p in Priority}
    total = sum(counts.values()) or 1
    max_count = max(counts.values()) or 1
    distribution = []
    for p in sorted(Priority, reverse=True):
        days = policy.deadline(p)
        distribution.append({
            "key": p.key, "label": p.label, "count": counts[p.key],
            "pct": 100 * counts[p.key] / total, "width": 100 * counts[p.key] / max_count,
            "days": days, "due": _fmt_date(analysis.reference_date + timedelta(days=days)),
            "color": PRIORITY_COLORS[p],
        })

    empty = pd.Series(dtype=object)
    cves = findings.loc[findings["has_cve"].astype(bool), "cve"] if len(findings) else empty
    kev_cves = findings.loc[findings["in_kev"].astype(bool), "cve"] if len(findings) else empty
    scans = scan_catalog(analysis.in_scope)
    kpis = {
        "hosts": len(hosts), "detections": len(dets), "findings": len(findings),
        "cves": int(cves.nunique()), "kev": int(kev_cves.nunique()),
        "urgent": counts["urgent"],
        "no_cve": int((~dets["has_cve"].astype(bool)).sum()) if len(dets) else 0,
    }

    max_score = float(hosts["score"].max()) if len(hosts) else 1.0
    host_rows = [
        {**row, "bar": 100 * row["score"] / (max_score or 1),
         "color": PRIORITY_COLORS[Priority(int(row["max_level"]))]}
        for row in hosts.head(top_hosts).to_dict(orient="records")
    ]
    vuln_rows = [
        {**row, "priority": Priority(int(row["priority_level"])).label,
         "color": PRIORITY_COLORS[Priority(int(row["priority_level"]))],
         "epss_txt": fmt_epss(row["epss"]) if pd.notna(row["epss"]) else "–"}
        for row in top_vulnerabilities(findings, top_vulns).to_dict(orient="records")
    ]
    urgent = dets[dets["priority_level"] == int(Priority.URGENT)] if len(dets) else dets

    comparison = None
    catalog = scan_catalog(analysis.all_detections)
    pair = default_pair(catalog)
    if pair:
        by_id = catalog.set_index("scan_id")
        summary = summarize(compare_scans(analysis.all_detections, *pair))
        comparison = {
            "summary": [{"key": k, "label": t(f"compare.status.{k}"), "count": v}
                        for k, v in summary.items()],
            "baseline": by_id.loc[pair[0][0], "scan_name"] or pair[0][0],
            "baseline_date": _fmt_date(by_id.loc[pair[0][0], "scan_date"]),
            "current": by_id.loc[pair[1][0], "scan_name"] or pair[1][0],
            "current_date": _fmt_date(by_id.loc[pair[1][0], "scan_date"]),
        }

    rules = policy.rules
    sev = lambda values: "/".join(v.capitalize() for v in values) or "–"  # noqa: E731
    annex = {
        "urgent": t("report.rule_urgent") if rules.urgent.in_kev else t("report.rule_urgent_off"),
        "high": t("report.rule_high", cvss=rules.high.cvss_min, epss=rules.high.epss_min,
                  sev=sev(rules.high.no_cve_severities)),
        "medium": t("report.rule_medium", cvss=rules.medium.cvss_min, epss=rules.medium.epss_min,
                    sev=sev(rules.medium.no_cve_severities)),
        "criticality": t("report.rule_criticality", default=policy.criticality.default,
                         bump_at=policy.criticality.bump_at,
                         levels=policy.criticality.bump_levels),
        "weights": [{"label": p.label, "weight": policy.host_score_weights.of(p),
                     "color": PRIORITY_COLORS[p]} for p in sorted(Priority, reverse=True)],
        "scope": t("report.scope_latest") if policy.scope.latest_scan_only
        else t("report.scope_all"),
    }

    return {
        "t": t, "version": __version__, "organization": organization,
        "fictitious": fictitious,
        "generated": datetime.now(UTC).astimezone().strftime("%d/%m/%Y %H:%M"),
        "reference_date": _fmt_date(analysis.reference_date),
        "kpis": kpis, "distribution": distribution, "hosts": host_rows, "vulns": vuln_rows,
        "urgent": urgent.head(max_urgent).to_dict(orient="records"),
        "urgent_more": max(0, len(urgent) - max_urgent),
        "urgent_days": policy.deadline(Priority.URGENT),
        "comparison": comparison, "annex": annex,
        "scans": scans.to_dict(orient="records"),
        "out_of_scope": analysis.out_of_scope,
        "feeds": [s.describe() for s in analysis.feed_statuses.values()],
        "fmt_date": _fmt_date, "fmt_num": _fmt_num, "fmt_epss": fmt_epss,
    }


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True, lstrip_blocks=True,
    )


def render_html(analysis, organization: str = "", **options) -> str:
    template = _environment().get_template("report.html.j2")
    return template.render(**build_context(analysis, organization, **options))


@register_report
class HtmlReport(ReportFormat):
    name = "html"
    label = "Rapport HTML (fichier unique, imprimable)"
    extension = "html"
    media_type = "text/html"

    def render(self, analysis, **options) -> bytes:
        return render_html(analysis, **options).encode("utf-8")
