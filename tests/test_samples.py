"""Le jeu d'exemple fictif est importable et couvre les cas prévus."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from priora.adapters import import_file

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"
DOC_NETS = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24")]


def _load():
    return [import_file(p) for p in sorted(SAMPLES.glob("openvas_*.csv"))]


def test_two_scans_at_different_dates():
    results = _load()
    assert len(results) == 2
    scan_ids = [{d.scan_id for d in r.detections} for r in results]
    assert all(len(s) == 1 for s in scan_ids) and scan_ids[0] != scan_ids[1]
    dates = [max(d.scan_date for d in r.detections).date() for r in results]
    assert dates[0] < dates[1]


def test_samples_are_fictitious_and_rich():
    detections = [d for r in _load() for d in r.detections]
    hosts = {d.host for d in detections}
    assert len(hosts) >= 20
    assert all(any(ipaddress.ip_address(h) in n for n in DOC_NETS) for h in hosts)
    assert len(detections) >= 300
    assert any(len(d.cves) >= 90 for d in detections)        # correctif cumulatif
    assert any(len(d.cves) > 1 for d in detections)
    assert any(not d.cves for d in detections)                # sans CVE
    assert any(not d.cves and d.scanner_severity == "High" for d in detections)
    assert all(r.skipped.get("log", 0) > 0 for r in _load())  # lignes Log présentes
    # doublons (hôte, CVE) dans un même scan
    first = _load()[0].detections
    pairs = [(d.host, c) for d in first for c in d.cves]
    assert len(pairs) > len(set(pairs))
