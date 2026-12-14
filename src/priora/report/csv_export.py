"""Exports CSV (tableau de priorisation, détections, hôtes)."""

from __future__ import annotations

import pandas as pd

from priora.report import ReportFormat, register_report
from priora.texts import t

FINDINGS_EXPORT = [
    "priority", "due_date", "host", "hostname", "role", "criticality", "cve", "title", "reason",
    "in_kev", "kev_date_added", "kev_ransomware", "epss", "epss_percentile", "cvss", "severity",
    "scanners", "ports", "n_detections", "scan_date", "solution",
]


def to_csv_bytes(df: pd.DataFrame, columns: list[str] | None = None) -> bytes:
    """CSV UTF-8 avec BOM (ouverture directe dans Excel), en-têtes en français."""
    columns = [c for c in (columns or list(df.columns)) if c in df.columns]
    out = df[columns].copy()
    for col in out.columns:
        if out[col].dtype == bool:
            out[col] = out[col].map({True: "oui", False: "non"})
    out.columns = [t(f"col.{c}") for c in columns]
    return out.to_csv(index=False).encode("utf-8-sig")


@register_report
class FindingsCsv(ReportFormat):
    name = "csv"
    label = "CSV (tableau de priorisation)"
    extension = "csv"
    media_type = "text/csv"

    def render(self, analysis, **options) -> bytes:
        return to_csv_bytes(analysis.findings, FINDINGS_EXPORT)
