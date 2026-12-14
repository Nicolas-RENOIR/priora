"""Constructeurs de données de test (détections et enrichissement maîtrisés)."""

from __future__ import annotations

from datetime import UTC, date, datetime

from priora.enrich import EnrichmentData
from priora.enrich.epss import EpssScore, EpssScores
from priora.enrich.kev import KevCatalog, KevEntry
from priora.models import Detection

_counter = iter(range(1, 1_000_000))


def det(host="192.0.2.1", cves=(), cvss=7.5, severity="High", scanner="openvas",
        scan_id="scan-1", day=1, oid=None, port=443, title=None, **kw) -> Detection:
    n = next(_counter)
    return Detection(
        scanner=scanner, scan_id=scan_id, detection_id=kw.pop("detection_id", f"r-{n}"),
        host=host, port=port, protocol="tcp" if port else None,
        title=title or f"Vuln {n}", scanner_finding_id=oid or f"1.2.3.{n}",
        scanner_severity=severity, cvss_score=cvss,
        scan_date=datetime(2026, 11, day, 12, 0, tzinfo=UTC), cves=list(cves), **kw,
    )


def enrichment(kev=(), epss=None, ransomware=()) -> EnrichmentData:
    catalog = KevCatalog(entries={
        c: KevEntry(cve=c, date_added=date(2024, 1, 2), ransomware=c in ransomware) for c in kev})
    scores = EpssScores(scores={c: EpssScore(v, 0.5) for c, v in (epss or {}).items()})
    return EnrichmentData(kev=catalog, epss=scores)
