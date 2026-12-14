"""Enrichissement des findings : CISA KEV, FIRST EPSS et (option) CVSS du NVD."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from priora.config import SourcesConfig, load_sources
from priora.enrich.epss import EpssScores, load_epss
from priora.enrich.feeds import FeedCache, FeedStatus, http_get
from priora.enrich.kev import KevCatalog, load_kev
from priora.enrich.nvd import NvdClient
from priora.models import Finding

# Petit cache en mémoire : (chemin, mtime) -> données analysées
_PARSED: dict[tuple[str, float], object] = {}


def _cached_parse(path: Path, parser: Callable[[Path], object]) -> object:
    key = (str(path.resolve()), path.stat().st_mtime)
    if key not in _PARSED:
        _PARSED[key] = parser(path)
    return _PARSED[key]


@dataclass
class EnrichmentData:
    kev: KevCatalog
    epss: EpssScores
    statuses: dict[str, FeedStatus] = field(default_factory=dict)
    nvd: NvdClient | None = None

    def enrich(self, finding: Finding) -> Finding:
        if finding.cve:
            entry = self.kev.get(finding.cve)
            if entry is not None:
                finding.in_kev = True
                finding.kev_date_added = entry.date_added
                finding.kev_ransomware = entry.ransomware
            score = self.epss.get(finding.cve)
            if score is not None:
                finding.epss = score.epss
                finding.epss_percentile = score.percentile
            if finding.cvss_score is None and self.nvd is not None:
                finding.cvss_score = self.nvd.cvss(finding.cve)
        return finding

    def enrich_all(self, findings: list[Finding]) -> list[Finding]:
        for finding in findings:
            self.enrich(finding)
        return findings


def load_enrichment(
    sources: SourcesConfig | None = None,
    force_download: bool = False,
    fetch: Callable[[str, float], bytes] = http_get,
) -> EnrichmentData:
    """Charge KEV et EPSS (cache, téléchargement ou snapshot) et renvoie leur état."""
    sources = sources or load_sources()
    cache = FeedCache(sources, fetch=fetch)
    statuses: dict[str, FeedStatus] = {}

    def _load(name, feed, parser):
        path, origin, error = cache.resolve(name, feed, parser, force_download=force_download)
        try:
            data = _cached_parse(path, parser)
        except Exception as exc:  # cache corrompu : repli sur le snapshot embarqué
            from priora.paths import resolve

            path, origin = resolve(feed.snapshot), "snapshot"
            error = f"{error or ''} {type(exc).__name__}: {exc}".strip()
            data = _cached_parse(path, parser)
        return path, origin, error, data

    kev_path, kev_origin, kev_error, kev = _load("kev", sources.kev, load_kev)
    statuses["kev"] = FeedStatus(
        name="kev", origin=kev_origin, path=kev_path,
        data_date=kev.released, records=len(kev), error=kev_error, version=kev.version,
    )
    epss_path, epss_origin, epss_error, epss = _load("epss", sources.epss, load_epss)
    statuses["epss"] = FeedStatus(
        name="epss", origin=epss_origin, path=epss_path,
        data_date=epss.score_date, records=len(epss), error=epss_error,
        version=epss.model_version,
    )
    nvd = None
    if sources.nvd.enabled and not sources.offline:
        nvd = NvdClient(sources.nvd.url, sources.cache_dir, sources.network.timeout_seconds)
    return EnrichmentData(kev=kev, epss=epss, statuses=statuses, nvd=nvd)


__all__ = ["EnrichmentData", "FeedStatus", "load_enrichment"]
