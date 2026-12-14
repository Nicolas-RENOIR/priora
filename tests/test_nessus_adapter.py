"""Adaptateur Nessus / Tenable : fixtures publiques réelles et cas limites."""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from priora.adapters import detect_format, import_file, read_export
from priora.adapters.nessus import parse_date, parse_score
from priora.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NESSUS, TENABLE = FIXTURES / "nessus", FIXTURES / "tenable"
ALL_FIXTURES = sorted(p for p in [*NESSUS.iterdir(), *TENABLE.iterdir()]
                      if not p.name.startswith("."))

NESSUS_CSV = "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Solution\n"


# --- fixtures réelles ----------------------------------------------------------

@pytest.mark.parametrize(
    "folder, name, expected",
    [
        (NESSUS, "nessus-template.csv", 5),        # Nessus Pro, scores « 75 » = 7,5
        (NESSUS, "nessus_many_vuln.csv", 4),       # Security Center, 529 lignes vides
        (NESSUS, "nessus_many_vuln2-all.csv", 1),  # 29 lignes « None » (informatives)
        (NESSUS, "nessus_many_vuln2-default.csv", 1),
        (NESSUS, "nessus_new.csv", 99),            # Tenable VM, nouvel export « ; »
        (NESSUS, "nessus_many_vuln.xml", 0),       # .nessus ne contenant que de l'info
        (NESSUS, "nessus_with_cvssv3.nessus", 25),
        (TENABLE, "issue_11102.csv", 3),           # Security Center, « Steps to Remediate »
        (TENABLE, "issue_9612.csv", 3),
        (TENABLE, "tenable_many_vuln.csv", 9),     # Tenable VM classique, lignes par CVE
    ],
)
def test_fixture_detection_counts(folder, name, expected):
    result = import_file(folder / name)
    assert result.ok, result.error
    assert result.adapter == "nessus"
    assert len(result.detections) == expected


@pytest.mark.parametrize("path", ALL_FIXTURES, ids=lambda p: p.name)
def test_every_fixture_is_detected_as_nessus(path):
    df, _ = read_export(path)
    assert detect_format(df) == "nessus"


def test_openvas_fixtures_are_not_taken_for_nessus(openvas_dir):
    for path in [*openvas_dir.glob("*.csv"), *openvas_dir.glob("*.xml")]:
        df, _ = read_export(path)
        assert detect_format(df) == "openvas", path.name


def test_nessus_professional_csv():
    result = import_file(NESSUS / "nessus-template.csv", scan_date=date(2026, 11, 2))
    first = result.detections[0]
    assert first.host == "192.168.0.100"
    assert (first.port, first.protocol) == (3389, "tcp")
    assert first.scanner_finding_id == "42873"
    assert first.cves == ["CVE-2016-2183"]
    assert first.cvss_score == 7.5  # « 75 » dans l'export : v3 préféré à v2 (« 50 »)
    assert first.scanner_severity == "High"
    assert first.scan_date == datetime(2026, 11, 2, tzinfo=UTC)
    assert not any("date de scan" in w for w in result.warnings)


def test_missing_scan_date_is_flagged():
    result = import_file(NESSUS / "nessus-template.csv")
    assert any("ne contient pas de date de scan" in w for w in result.warnings)


def test_security_center_csv():
    result = import_file(NESSUS / "nessus_many_vuln.csv")
    assert result.skipped == {"empty": 529}
    det = next(d for d in result.detections if len(d.cves) > 1)
    assert det.cves == ["CVE-2013-2566", "CVE-2015-2808"]
    # « Jan 5, 2021 10:24:08 MST » = 17:24:08 UTC
    assert det.scan_date == datetime(2021, 1, 5, 17, 24, 8, tzinfo=UTC)
    assert det.scanner_severity == "Medium"


def test_security_center_netbios_name_and_remediation():
    det = import_file(TENABLE / "issue_9612.csv").detections[0]
    assert det.hostname == "ECODARCHDB"  # « WORKGROUP\ECODARCHDB »
    assert det.scanner_severity == "Critical"
    assert det.cvss_score == 10.0
    remediation = import_file(TENABLE / "issue_11102.csv").detections[0]
    assert remediation.solution  # colonne « Steps to Remediate »


def test_tenable_vm_rows_per_cve_are_grouped():
    result = import_file(TENABLE / "tenable_many_vuln.csv")
    mariadb = next(d for d in result.detections if "mariadb" in d.title)
    assert len(mariadb.cves) == 10  # 10 lignes, une par CVE
    assert mariadb.host == "127.0.0.1"
    assert mariadb.hostname == "ip-127-0-0-1.us-west-2.compute.internal"
    assert mariadb.port is None  # port 0 = niveau hôte
    assert mariadb.cvss_score == 7.5  # CVSS3 Base Score
    assert len({d.uid for d in result.detections}) == len(result.detections)


def test_tenable_vm_new_export():
    result = import_file(NESSUS / "nessus_new.csv")
    det = result.detections[0]
    assert (det.host, det.hostname) == ("10.0.0.1", "Blah1")
    assert det.scan_id == "a8c86324-469d-46aa-9176-50b1daaf1cd9"
    assert det.scan_date == datetime(2023, 7, 12, 12, 14, 16, 850000, tzinfo=UTC)
    assert sum(len(d.cves) for d in result.detections) > 0


def test_nessus_xml():
    result = import_file(NESSUS / "nessus_with_cvssv3.nessus")
    php = next(d for d in result.detections if d.scanner_finding_id == "31649")
    assert (php.host, php.hostname) == ("44.228.249.3", "testphp.vulnweb.com")
    assert (php.port, php.protocol) == (80, "tcp")
    assert len(php.cves) == 15
    assert php.scanner_severity == "High"
    assert php.scan_name == "dummy scan"
    assert php.scan_date == datetime(2022, 3, 23, 14, 7, 52, tzinfo=UTC)  # HOST_END_TIMESTAMP
    assert result.skipped == {"info": 23}


def test_informational_rows_are_kept_on_request():
    assert len(import_file(NESSUS / "nessus_many_vuln.xml", keep_log=True).detections) == 7
    kept = import_file(NESSUS / "nessus_many_vuln2-all.csv", keep_log=True)
    assert len(kept.detections) == 29  # 30 lignes, dont un plugin répété sur le même port
    assert {d.scanner_severity for d in kept.detections} == {"Info", "Medium"}


# --- cas limites -----------------------------------------------------------------

def test_fixed_vulnerabilities_are_skipped():
    csv = (NESSUS_CSV.replace("Solution", "Vulnerability State,Host End")
           + "1,CVE-2024-0001,9.8,Critical,192.0.2.1,tcp,22,a,Fixed,2026-01-01T00:00:00Z\n"
           + "2,CVE-2024-0002,9.8,Critical,192.0.2.1,tcp,22,b,Active,2026-01-01T00:00:00Z\n")
    result = import_file(csv.encode(), "t.csv")
    assert [d.title for d in result.detections] == ["b"]
    assert result.skipped == {"fixed": 1}


def test_hostname_only_export_and_numeric_severity():
    csv = ("Plugin ID,Name,Host,Port,Protocol,Severity,CVSS,Host End\n"
           "1,a,SRV.example.org,443,TCP,4,9.8,2026-01-01T00:00:00Z\n"
           "2,b,srv.example.org,0,tcp,0,,2026-01-01T00:00:00Z\n")
    result = import_file(csv.encode(), "t.csv")
    assert [(d.host, d.scanner_severity, d.port) for d in result.detections] == [
        ("srv.example.org", "Critical", 443)]
    assert result.skipped == {"info": 1}


def test_unreadable_score_is_reported():
    csv = NESSUS_CSV + "1,,abc,High,192.0.2.1,tcp,80,a,\n"
    result = import_file(csv.encode(), "t.csv", scan_date=date(2026, 1, 1))
    assert result.detections[0].cvss_score is None
    assert any("CVSS illisible" in w for w in result.warnings)


@pytest.mark.parametrize("value, expected", [
    ("7.5", 7.5), ("75", 7.5), ("100", 10.0), ("6,1", 6.1), ("", None), ("0", 0.0)])
def test_parse_score(value, expected):
    assert parse_score(value) == expected


@pytest.mark.parametrize("value, expected", [
    ("2023-06-08T01:07:18.371Z", datetime(2023, 6, 8, 1, 7, 18, 371000, tzinfo=UTC)),
    ("Feb 5, 2024 21:01:08 UTC", datetime(2024, 2, 5, 21, 1, 8, tzinfo=UTC)),
    ("Jan 5, 2021 10:24:08 MST", datetime(2021, 1, 5, 17, 24, 8, tzinfo=UTC)),
    ("Wed Mar 23 15:07:52 2022", datetime(2022, 3, 23, 15, 7, 52, tzinfo=UTC)),
    ("1648044472", datetime(2022, 3, 23, 14, 7, 52, tzinfo=UTC)),
])
def test_parse_date(value, expected):
    assert parse_date(value) == expected


def test_unknown_timezone_is_rejected():
    with pytest.raises(ValueError):
        parse_date("Jan 5, 2021 10:24:08 XYZ")


# --- sécurité XML ----------------------------------------------------------------

def test_xml_entities_are_refused():
    bomb = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">'
            b'<!ENTITY b "&a;&a;&a;&a;">]><NessusClientData_v2>&b;</NessusClientData_v2>')
    result = import_file(bomb, "bomb.nessus")
    assert not result.ok
    assert "refusé" in result.error


def test_external_entity_is_refused():
    xxe = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b"<NessusClientData_v2><Report name='&x;'/></NessusClientData_v2>")
    result = import_file(xxe, "xxe.nessus")
    assert not result.ok
    assert "passwd" not in result.error


def test_unknown_xml_and_broken_xml():
    assert "non reconnu" in import_file(b"<?xml version='1.0'?><foo/>", "x.xml").error
    broken = import_file(b"<NessusClientData_v2><Report", "x.nessus")
    assert "Lecture XML impossible" in broken.error
    empty = import_file(b"<NessusClientData_v2><Report name='s'/></NessusClientData_v2>",
                        "x.nessus")
    assert empty.ok and empty.detections == []
    assert any("Aucune détection" in w for w in empty.warnings)


# --- ligne de commande ---------------------------------------------------------------

def test_cli_import_with_scan_date(capsys):
    code = main(["import", str(NESSUS / "nessus-template.csv"), "--scan-date", "2026-11-02",
                 "--limit", "1"])
    out = capsys.readouterr().out
    assert code == 0
    assert "[nessus]" in out
    assert "192.168.0.100" in out
