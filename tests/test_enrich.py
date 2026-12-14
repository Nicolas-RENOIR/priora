"""Enrichissement KEV / EPSS, cache et fonctionnement hors ligne (sans réseau)."""

from __future__ import annotations

import gzip
import json
import os
import time
from datetime import date

import pytest

from priora.config import load_sources
from priora.enrich import load_enrichment
from priora.enrich.epss import parse_epss
from priora.enrich.nvd import NvdClient
from priora.models import Finding

KEV_DOC = {
    "catalogVersion": "2099.01.01",
    "dateReleased": "2099-01-01T10:00:00.000Z",
    "count": 1,
    "vulnerabilities": [
        {"cveID": "CVE-2099-0001", "dateAdded": "2098-12-31",
         "knownRansomwareCampaignUse": "Known", "vendorProject": "X", "product": "Y"},
    ],
}
EPSS_CSV = (
    b"#model_version:v2099.01.01,score_date:2099-01-01T00:00:00Z\n"
    b"cve,epss,percentile\nCVE-2099-0001,0.42000,0.97000\n"
)


def _fake_fetch(calls):
    def fetch(url, timeout):
        calls.append(url)
        if url.endswith(".json"):
            return json.dumps(KEV_DOC).encode()
        return gzip.compress(EPSS_CSV)
    return fetch


def _failing_fetch(calls):
    def fetch(url, timeout):
        calls.append(url)
        raise OSError("réseau indisponible")
    return fetch


def _finding(cve):
    return Finding(detection_uid="openvas:1", scanner="openvas", scan_id="s", host="192.0.2.1",
                   cve=cve, cvss_score=9.8)


def test_offline_uses_embedded_snapshots():
    calls = []
    data = load_enrichment(fetch=_failing_fetch(calls))
    assert calls == []  # hors ligne (PRIORA_OFFLINE=1 dans conftest)
    assert data.statuses["kev"].origin == "snapshot"
    assert data.statuses["epss"].origin == "snapshot"
    assert "CVE-2021-44228" in data.kev
    assert data.epss.get("CVE-2021-44228") is not None
    assert data.statuses["kev"].data_date is not None
    assert data.statuses["epss"].data_date is not None
    assert data.statuses["kev"].age_days() >= 0
    assert "copie embarquée" in data.statuses["kev"].describe()


def test_enrichment_of_findings_from_snapshot():
    data = load_enrichment()
    log4shell = data.enrich(_finding("CVE-2021-44228"))
    assert log4shell.in_kev and log4shell.kev_date_added is not None
    assert log4shell.epss is not None and 0 <= log4shell.epss <= 1
    no_cve = data.enrich(_finding(None))
    assert not no_cve.in_kev and no_cve.epss is None
    unknown = data.enrich(_finding("CVE-1900-0001"))
    assert not unknown.in_kev and unknown.epss is None


def test_download_then_cache(monkeypatch):
    monkeypatch.setenv("PRIORA_OFFLINE", "0")
    calls = []
    data = load_enrichment(fetch=_fake_fetch(calls))
    assert len(calls) == 2
    assert data.statuses["kev"].origin == "download"
    assert data.statuses["epss"].data_date == date(2099, 1, 1)
    finding = data.enrich(_finding("CVE-2099-0001"))
    assert finding.in_kev and finding.kev_ransomware and finding.epss == 0.42
    # second chargement : cache encore valide, aucun téléchargement
    data2 = load_enrichment(fetch=_fake_fetch(calls))
    assert len(calls) == 2 and data2.statuses["kev"].origin == "cache"


def test_expired_cache_and_failed_download_falls_back_to_stale_cache(monkeypatch):
    monkeypatch.setenv("PRIORA_OFFLINE", "0")
    load_enrichment(fetch=_fake_fetch([]))
    sources = load_sources()
    old = time.time() - (sources.cache.ttl_hours + 1) * 3600
    for f in sources.cache_dir.iterdir():
        os.utime(f, (old, old))
    calls = []
    data = load_enrichment(fetch=_failing_fetch(calls))
    assert len(calls) == 2
    assert data.statuses["kev"].origin == "stale_cache"
    assert "Téléchargement impossible" in data.statuses["kev"].error
    assert "CVE-2099-0001" in data.kev


def test_failed_download_without_cache_uses_snapshot(monkeypatch):
    monkeypatch.setenv("PRIORA_OFFLINE", "0")
    data = load_enrichment(fetch=_failing_fetch([]))
    assert data.statuses["kev"].origin == "snapshot"
    assert data.statuses["kev"].error


def test_invalid_download_never_replaces_cache(monkeypatch):
    monkeypatch.setenv("PRIORA_OFFLINE", "0")
    load_enrichment(fetch=_fake_fetch([]))
    data = load_enrichment(force_download=True, fetch=lambda url, timeout: b"<html>erreur</html>")
    assert data.statuses["kev"].origin == "stale_cache"
    assert "CVE-2099-0001" in data.kev  # l'ancien cache est intact


def test_force_download_in_offline_mode_reports_it():
    data = load_enrichment(force_download=True, fetch=_failing_fetch([]))
    assert data.statuses["kev"].origin == "snapshot"
    assert "hors ligne" in data.statuses["kev"].error


def test_parse_epss_plain_and_gzip():
    for raw in (EPSS_CSV, gzip.compress(EPSS_CSV)):
        scores = parse_epss(raw)
        assert scores.model_version == "v2099.01.01"
        assert scores.get("CVE-2099-0001").percentile == 0.97


def test_parse_epss_rejects_garbage():
    with pytest.raises(ValueError):
        parse_epss(b"hello,world\n1,2\n")


def test_nvd_client_uses_cache(tmp_path):
    calls = []

    def fetch(url, timeout):
        calls.append(url)
        return json.dumps({"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": 8.1}}]}}}]}).encode()

    client = NvdClient("https://nvd.example/api", tmp_path, fetch=fetch, min_interval=0)
    assert client.cvss("CVE-2024-6387") == 8.1
    assert client.cvss("CVE-2024-6387") == 8.1
    assert len(calls) == 1 and "cveId=CVE-2024-6387" in calls[0]
    assert NvdClient("https://nvd.example/api", tmp_path, fetch=fetch).cvss("CVE-2024-6387") == 8.1


def test_nvd_disabled_by_default():
    assert load_sources().nvd.enabled is False
    assert load_enrichment().nvd is None
