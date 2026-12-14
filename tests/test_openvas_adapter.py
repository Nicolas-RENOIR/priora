from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from priora.adapters import detect_format, import_file, read_csv_export, read_export
from priora.adapters.openvas import OpenVASAdapter, parse_timestamp
from priora.models import extract_cves

HEADER = (
    "IP,Hostname,Port,Port Protocol,CVSS,Severity,Solution Type,NVT Name,Summary,"
    "Specific Result,NVT OID,CVEs,Task ID,Task Name,Timestamp,Result ID,Impact,Solution,"
    "Affected Software/OS,Vulnerability Insight,Vulnerability Detection Method,"
    "Product Detection Result,BIDs,CERTs,Other References\n"
)


def _row(**kw: str) -> str:
    base = {
        "IP": "192.0.2.10", "Hostname": "", "Port": "443", "Port Protocol": "tcp",
        "CVSS": "7.5", "Severity": "High", "Solution Type": "VendorFix", "NVT Name": "Test",
        "Summary": "", "Specific Result": "", "NVT OID": "1.3.6.1.4.1.25623.1.0.1",
        "CVEs": "", "Task ID": "task-1", "Task Name": "t", "Timestamp": "2024-01-01T00:00:00Z",
        "Result ID": "r-1", "Impact": "", "Solution": "", "Affected Software/OS": "",
        "Vulnerability Insight": "", "Vulnerability Detection Method": "",
        "Product Detection Result": "", "BIDs": "", "CERTs": "", "Other References": "",
    }
    base.update(kw)
    return ",".join('"' + v.replace('"', '""') + '"' for v in base.values()) + "\n"


# --- fixtures réelles ----------------------------------------------------------

@pytest.mark.parametrize(
    "name, expected",
    [
        ("no_vuln.csv", 0),
        ("one_vuln.csv", 1),
        ("many_vuln.csv", 4),
        ("report_detail_v2.csv", 1),
        ("report_using_CVE.csv", 43),
        ("report_using_openVAS.csv", 1),  # 12 lignes « Log » exclues
    ],
)
def test_fixture_detection_counts(openvas_dir, name, expected):
    result = import_file(openvas_dir / name)
    assert result.ok, result.error
    assert result.adapter == "openvas"
    assert len(result.detections) == expected


def test_empty_file_reports_no_detection_without_error(openvas_dir):
    result = import_file(openvas_dir / "no_vuln.csv")
    assert result.ok
    assert result.detections == []
    assert any("Aucune détection" in w for w in result.warnings)


def test_autodetect_all_fixtures(openvas_dir):
    for path in [*openvas_dir.glob("*.csv"), *openvas_dir.glob("*.xml")]:
        df, _ = read_export(path)
        assert detect_format(df) == "openvas", path.name


def test_one_vuln_fields(openvas_dir):
    (det,) = import_file(openvas_dir / "one_vuln.csv").detections
    assert det.host == "10.0.0.8"
    assert det.hostname == ""
    assert det.port == 22 and det.protocol == "tcp"
    assert det.cvss_score == 4.3 and det.scanner_severity == "Medium"
    assert det.scanner_finding_id == "1.3.6.1.4.1.25623.1.0.105611"
    assert det.detection_id == "ad08dbdb-0d0a-4216-9e09-f5d2f44c1cb9"
    assert det.scan_id == "c122f831-2481-46d3-97e7-9755e5eeca30"
    assert det.cves == []
    assert det.solution == "Disable the weak encryption algorithms."
    assert det.scan_date == datetime(2021, 2, 25, 20, 1, 27, tzinfo=UTC)


def test_many_vuln_host_level_and_no_cve_high(openvas_dir):
    dets = import_file(openvas_dir / "many_vuln.csv").detections
    by_title = {d.title: d for d in dets}
    tcp = by_title["TCP timestamps"]
    assert tcp.port is None and tcp.protocol is None  # niveau hôte
    tls = by_title["SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection"]
    assert tls.cves == ["CVE-2011-3389", "CVE-2015-0204"]
    creds = next(d for d in dets if d.title.startswith("HTTP Brute Force Logins"))
    assert creds.cves == [] and creds.scanner_severity == "High" and creds.cvss_score == 9.0


def test_multiline_fields_preserved(openvas_dir):
    (det,) = import_file(openvas_dir / "one_vuln.csv").detections
    df, _ = read_csv_export(openvas_dir / "one_vuln.csv")
    assert "\n" in df.loc[0, "Specific Result"]
    assert det.title == "SSH Weak Encryption Algorithms Supported"


def test_detection_with_93_cves_and_offset_timestamp(openvas_dir):
    result = import_file(openvas_dir / "report_detail_v2.csv")
    (det,) = result.detections
    assert len(det.cves) == 93
    assert len(set(det.cves)) == 93
    assert len(det.to_findings()) == 93
    assert {f.detection_uid for f in det.to_findings()} == {det.uid}
    assert det.scan_date.utcoffset() == timedelta(hours=2)
    assert det.scan_date == datetime(2025, 8, 22, 14, 27, 22, tzinfo=UTC)
    # Colonnes QoD / EPSS de l'export récent : présentes mais ignorées
    df, _ = read_csv_export(openvas_dir / "report_detail_v2.csv")
    assert "Max Severity EPSS score" in df.columns
    assert "epss" not in det.model_dump()


def test_cve_taken_from_nvt_name_when_column_empty(openvas_dir):
    dets = import_file(openvas_dir / "report_using_CVE.csv").detections
    assert all(len(d.cves) == 1 for d in dets)
    assert all(d.cves[0] == d.title for d in dets)
    assert all(d.port is None for d in dets)
    assert "CVE-2021-26691" in {d.cves[0] for d in dets}


def test_log_rows_excluded_by_default_and_kept_on_demand(openvas_dir):
    path = openvas_dir / "report_using_openVAS.csv"
    default = import_file(path)
    assert default.skipped == {"log": 12}
    kept = import_file(path, keep_log=True)
    assert len(kept.detections) == 13
    assert sum(d.scanner_severity == "Log" for d in kept.detections) == 12


def test_certs_and_bids_not_stored(openvas_dir):
    (det,) = import_file(openvas_dir / "report_detail_v2.csv").detections
    dumped = str(det.model_dump())
    assert "CB-K" not in dumped and "DFN-CERT" not in dumped


# --- cas synthétiques ----------------------------------------------------------

@pytest.mark.parametrize(
    "value, expected",
    [
        ("2021-05-26T20:50:18Z", datetime(2021, 5, 26, 20, 50, 18, tzinfo=UTC)),
        ("2025-08-22T16:27:22+02:00",
         datetime(2025, 8, 22, 16, 27, 22, tzinfo=timezone(timedelta(hours=2)))),
        ("2024-03-18T21:29:42", datetime(2024, 3, 18, 21, 29, 42, tzinfo=UTC)),
    ],
)
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == expected


def test_cve_fallback_specific_result():
    csv = HEADER + _row(**{"NVT Name": "x",
                           "Specific Result": "Vulnerable per CVE-2024-3400\nand cve-2024-3400"})
    (det,) = import_file(csv.encode()).detections
    assert det.cves == ["CVE-2024-3400"]


def test_cve_column_takes_precedence_over_name():
    csv = HEADER + _row(**{"NVT Name": "About CVE-2000-0001",
                           "CVEs": "CVE-2021-44228, CVE-2021-45046"})
    (det,) = import_file(csv.encode()).detections
    assert det.cves == ["CVE-2021-44228", "CVE-2021-45046"]


def test_bom_and_multiline_quoted_field():
    csv = HEADER + _row(Solution='Line 1, with comma\n"quoted" line 2')
    (det,) = import_file(("﻿" + csv).encode("utf-8")).detections
    assert det.solution == 'Line 1, with comma\n"quoted" line 2'
    assert det.host == "192.0.2.10"


def test_empty_port_and_protocol_are_null():
    csv = HEADER + _row(Port="", **{"Port Protocol": ""})
    (det,) = import_file(csv.encode()).detections
    assert det.port is None and det.protocol is None


def test_missing_optional_columns_warns_but_parses():
    csv = (
        "IP,CVSS,Severity,NVT Name,NVT OID,Timestamp\n"
        "192.0.2.5,5.0,Medium,Some check,1.2.3,2024-01-01T00:00:00Z\n"
    )
    result = import_file(csv.encode())
    assert result.ok and len(result.detections) == 1
    det = result.detections[0]
    assert det.detection_id.startswith("h-")  # identifiant calculé
    assert any("Colonnes facultatives absentes" in w for w in result.warnings)


def test_unknown_format_is_reported():
    result = import_file(b"foo,bar\n1,2\n")
    assert not result.ok and "Format non reconnu" in result.error


def test_bad_timestamp_row_skipped_with_warning():
    csv = HEADER + _row(Timestamp="not a date") + _row(**{"Result ID": "r-2"})
    result = import_file(csv.encode())
    assert len(result.detections) == 1
    assert result.skipped == {"bad_date": 1}


def test_duplicate_result_id_skipped():
    csv = HEADER + _row() + _row()
    result = import_file(csv.encode())
    assert len(result.detections) == 1 and result.skipped == {"duplicate": 1}


def test_extract_cves_regex():
    assert extract_cves("CVE-2014-0160 / cve-2021-44228 CVE-2014-0160 CVE-99-1") == [
        "CVE-2014-0160", "CVE-2021-44228"]


def test_adapter_interface():
    adapter = OpenVASAdapter()
    df, _ = read_csv_export((HEADER + _row()).encode())
    assert OpenVASAdapter.detect(df)
    assert len(adapter.parse(df)) == 1


# --- rapport XML ------------------------------------------------------------------

@pytest.mark.parametrize("name, expected", [
    ("no_vuln.xml", 0), ("one_vuln.xml", 1), ("many_vuln.xml", 44), ("report_detail_v2.xml", 1)])
def test_xml_fixture_detection_counts(openvas_dir, name, expected):
    result = import_file(openvas_dir / name)
    assert result.ok, result.error
    assert result.adapter == "openvas"
    assert len(result.detections) == expected


def test_xml_matches_csv_of_the_same_scan(openvas_dir):
    """report_detail_v2 est publié en CSV et en XML : même détection, hors date
    (les deux fichiers ont été anonymisés séparément)."""
    csv = import_file(openvas_dir / "report_detail_v2.csv").detections[0]
    xml = import_file(openvas_dir / "report_detail_v2.xml").detections[0]
    fields = ("host", "hostname", "port", "protocol", "title", "scanner_finding_id",
              "scanner_severity", "cvss_score", "cves", "scan_id", "scan_name", "detection_id",
              "solution")
    assert {f: getattr(xml, f) for f in fields} == {f: getattr(csv, f) for f in fields}
    assert len(xml.cves) == 93
    assert xml.scan_date == datetime(2025, 8, 22, 16, 55, 31,
                                     tzinfo=timezone(timedelta(hours=2)))


def test_xml_host_level_port_and_old_cve_refs(openvas_dir):
    det = import_file(openvas_dir / "one_vuln.xml").detections[0]
    assert (det.port, det.protocol) == (None, None)  # « general/tcp »
    assert len(det.cves) == 12
    assert det.scan_name == "dc01-testlab-scan"


def test_reused_result_ids_get_derived_ids(openvas_dir):
    """many_vuln.xml (anonymisé) répète un même Result ID pour 44 résultats différents."""
    result = import_file(openvas_dir / "many_vuln.xml")
    assert len({d.uid for d in result.detections}) == 44
    assert any("réutilisés" in w for w in result.warnings)
    # le même fichier importé deux fois donne les mêmes identifiants (dédoublonnage)
    again = import_file(openvas_dir / "many_vuln.xml")
    assert [d.uid for d in again.detections] == [d.uid for d in result.detections]


def _report(results: str, extra: str = "") -> bytes:
    return (f'<report id="r" format_id="f"><report id="r"><gmp><version>22.4</version></gmp>'
            f'<task id="t1"><name>Scan</name></task><scan_start>2026-01-05T10:00:00Z'
            f"</scan_start>{extra}<results>{results}</results></report></report>").encode()


def _result(rid: str, threat: str = "High", severity: str = "7.5") -> str:
    return (f'<result id="{rid}"><host>192.0.2.7<hostname>web</hostname></host>'
            f'<port>443/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>Test</name>'
            f'<refs><ref type="cve" id="CVE-2024-0001"/></refs></nvt>'
            f"<threat>{threat}</threat><severity>{severity}</severity></result>")


def test_xml_false_positive_and_log_rows():
    xml = _report(_result("a") + _result("b", "False Positive", "-1.0")
                  + _result("c", "Log", "0.0"))
    result = import_file(xml, "r.xml")
    assert [d.detection_id for d in result.detections] == ["a"]
    assert result.skipped == {"false_positive": 1, "log": 1}
    det = result.detections[0]
    assert det.scan_date == datetime(2026, 1, 5, 10, tzinfo=UTC)  # repli : scan_start
    assert (det.port, det.protocol, det.hostname, det.scan_id) == (443, "tcp", "web", "t1")


def test_xml_nested_results_are_ignored():
    nested = f"<host><detail><source>{_result('produit')}</source></detail></host>"
    result = import_file(_report(_result("a"), extra=nested), "r.xml")
    assert [d.detection_id for d in result.detections] == ["a"]


def test_xml_report_from_another_tool_is_rejected():
    result = import_file(b"<report><item>x</item></report>", "autre.xml")
    assert not result.ok
    assert "non reconnu" in result.error


def test_xml_entities_are_refused():
    xxe = (b'<?xml version="1.0"?><!DOCTYPE report [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b"<report><gmp/>&x;</report>")
    result = import_file(xxe, "r.xml")
    assert not result.ok
    assert "refusé" in result.error
