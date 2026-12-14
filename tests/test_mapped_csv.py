"""Adaptateur générique « CSV mappé »."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import enrichment

from priora.adapters import detect_format, import_file, read_csv_export
from priora.adapters.mapped_csv import (
    MappedCsvAdapter,
    available_mappings,
    load_mapping,
    parse_cvss,
)
from priora.pipeline import analyze, load_samples
from priora.scoring.compare import default_pair, scan_catalog
from priora.scoring.policy import Policy

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "samples" / "autre_scanner_ardoise_2026-11-20.csv"
EXAMPLE_MAPPING = ROOT / "config" / "mappings" / "exemple_autre_scanner.yaml"

MINIMAL = {"name": "mini", "columns": {"host": "ip", "title": "name", "cve": "cve",
                                       "cvss": "score", "severity": "sev", "date": "when",
                                       "port": "port"}}


def test_example_mapping_is_valid_and_registered():
    mapping = load_mapping(EXAMPLE_MAPPING)
    assert mapping.name == "sonde" and mapping.columns.host == "Asset"
    assert "exemple_autre_scanner" in available_mappings()


def test_sample_is_autodetected_and_parsed():
    df, _ = read_csv_export(SAMPLE)
    assert detect_format(df) == "mapped_csv"
    result = import_file(SAMPLE)
    assert result.ok and result.adapter == "mapped_csv"
    assert len(result.detections) == 15 and result.skipped == {"excluded": 3}
    by_title = {d.title: d for d in result.detections}
    netlogon = by_title["Netlogon Elevation of Privilege"]
    assert netlogon.scanner == "sonde" and netlogon.cvss_score == 10.0  # vecteur ignoré
    assert netlogon.scanner_severity == "Critical"  # severity_map
    assert netlogon.scan_date == datetime(2026, 11, 20, 9, 36, tzinfo=UTC)
    assert by_title["OpenSSH signal handler race"].cvss_score == 8.1  # virgule décimale
    assert by_title["OpenSSH 9.x multiple issues"].cves == ["CVE-2025-26465", "CVE-2025-26466"]
    assert by_title["OpenSSL denial of service (2024)"].cves == ["CVE-2024-0727", "CVE-2024-4741"]
    assert by_title["OpenSSL denial of service (2024)"].port is None
    assert "\n" in by_title["MOVEit Transfer SQL injection"].solution
    assert by_title["SMB signing not required"].cves == []


def test_explicit_mapping_from_dict_with_iso_dates():
    csv = (b"ip,name,cve,score,sev,when,port\n"
           b"192.0.2.7,Thing CVE-2021-44228,,9.8,High,2026-11-01T10:00:00+01:00,8080\n"
           b"192.0.2.8,No cve,,9.0,High,2026-11-01,\n")
    result = import_file(csv, adapter=MappedCsvAdapter(mapping=MINIMAL))
    first, second = result.detections
    assert first.cves == ["CVE-2021-44228"]  # repli sur le titre
    assert first.port == 8080 and first.scan_date.utcoffset().total_seconds() == 3600
    assert second.cves == [] and second.port is None
    assert first.scan_id == "mini:upload.csv"


def test_mapping_requires_host_and_title_columns():
    result = import_file(b"a,b\n1,2\n", adapter=MappedCsvAdapter(mapping=MINIMAL))
    assert not result.ok and "Colonnes obligatoires manquantes" in result.error


def test_mapped_csv_without_mapping_reports_error():
    result = import_file(b"a,b\n1,2\n", adapter="mapped_csv")
    assert not result.ok and "correspondance" in result.error.lower()


def test_missing_date_and_cvss_columns_warn():
    mapping = {"name": "nodate", "columns": {"host": "ip", "title": "name"}}
    result = import_file(b"ip,name\n192.0.2.1,Weak thing\n",
                         adapter=MappedCsvAdapter(mapping=mapping))
    assert len(result.detections) == 1
    assert any("date d'import" in w for w in result.warnings)
    assert any("CVSS" in w for w in result.warnings)


def test_invalid_mapping_rejected():
    with pytest.raises(ValueError):
        load_mapping({"name": "bad name!", "columns": {"host": "ip"}})


@pytest.mark.parametrize("raw, expected", [
    ("7.5", 7.5), ("7,5", 7.5), ("9.8 (AV:N/AC:L)", 9.8), ("", None), ("n/a", None),
    ("42", None)])
def test_parse_cvss(raw, expected):
    assert parse_cvss(raw) == expected


def test_multi_scanner_dedup_on_samples():
    results, inventory = load_samples()
    assert {r.adapter for r in results} == {"openvas", "mapped_csv"}
    a = analyze(results, Policy(), enrichment(kev=["CVE-2020-1472"]), inventory)
    f = a.findings
    row = f[(f.host == "198.51.100.6") & (f.cve == "CVE-2020-1472")].iloc[0]
    assert row.scanners == "openvas, sonde" and row.n_detections == 2
    # même CVE sur deux hôtes différents : jamais fusionnés
    ssh = a.findings[a.findings.cve == "CVE-2024-6387"]
    assert ssh.host.is_unique and len(ssh) >= 2
    # la comparaison par défaut oppose deux scans du même scanner
    base, cur = default_pair(scan_catalog(a.all_detections))
    catalog = scan_catalog(a.all_detections).set_index("scan_id")
    assert catalog.loc[base[0], "scanner"] == catalog.loc[cur[0], "scanner"] == "openvas"
