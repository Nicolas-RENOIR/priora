"""Adaptateur Qualys : fixtures publiques réelles et cas limites."""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from priora.adapters import detect_format, import_file, read_csv_export, read_export
from priora.adapters.qualys import parse_date, parse_score, plain_text

QUALYS = Path(__file__).resolve().parent / "fixtures" / "qualys"
OTHER_FIXTURES = sorted(p for p in QUALYS.parent.glob("*/*")
                        if p.parent.name != "qualys" and not p.name.startswith("."))


# --- fixtures réelles ----------------------------------------------------------

@pytest.mark.parametrize(
    "name, expected",
    [
        ("Qualys_Sample_Report.csv", 6),             # VMDR « Vulnerabilities »
        ("empty.csv", 0),
        ("monthly_pci_issue6932.csv", 1),            # rapport PCI, colonnes en majuscules
        ("Qualys_Sample_Report.xml", 92),            # ASSET_DATA_REPORT : 209 « Ig » exclues
        ("empty.xml", 0),
        ("qualys_infrascan_webgui_0.xml", 0),        # XML SCAN sans vulnérabilité
        ("qualys_infrascan_webgui_1.xml", 1),
        ("qualys_infrascan_webgui_3.xml", 1),
        ("qualys_infrascan_webgui_multiple.xml", 8),  # VULNS + PRACTICES ; INFOS exclues
    ],
)
def test_fixture_detection_counts(name, expected):
    result = import_file(QUALYS / name)
    assert result.ok, result.error
    assert result.adapter == "qualys"
    assert len(result.detections) == expected


@pytest.mark.parametrize("path", sorted(QUALYS.glob("[!.]*")), ids=lambda p: p.name)
def test_every_fixture_is_detected_as_qualys(path):
    df, _ = read_export(path)
    assert detect_format(df) == "qualys"


@pytest.mark.parametrize("path", OTHER_FIXTURES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_other_scanners_are_not_taken_for_qualys(path):
    df, _ = read_export(path)
    assert detect_format(df) != "qualys"


def test_vmdr_csv():
    result = import_file(QUALYS / "Qualys_Sample_Report.csv")
    det = next(d for d in result.detections if d.cves)
    assert det.host == "10.98.57.180"
    assert det.hostname == "ip-10-98-57-180.eu-west-1.compute.internal"
    assert det.port is None  # port vide : niveau hôte
    assert det.scanner_severity == "Critical"  # gravité Qualys 5
    assert det.cvss_score == 9.9  # « 9.9 (AV:N/…) » dans CVSS3 Base
    assert len(det.cves) == 23
    # « Last Detected » : « 05/25/2021 07:36:58 », mois en premier
    assert det.scan_date == datetime(2021, 5, 25, 7, 36, 58, tzinfo=UTC)
    assert not any("date de scan" in w for w in result.warnings)


def test_pci_csv_uses_day_first_dates():
    det = import_file(QUALYS / "monthly_pci_issue6932.csv").detections[0]
    assert (det.host, det.hostname, det.port, det.protocol) == (
        "192.168.0.1", "abv.xyw.com.fj", 80, "tcp")
    assert det.scan_date == datetime(2022, 9, 22, 13, 1, tzinfo=UTC)  # « 22/09/2022 13:01 »
    assert det.scanner_severity == "Medium"
    assert det.cvss_score == 6.4
    assert "<P>" not in det.solution  # HTML Qualys converti en texte


def test_asset_data_report_xml():
    result = import_file(QUALYS / "Qualys_Sample_Report.xml")
    assert result.skipped == {"info_gathered": 209}
    amd = next(d for d in result.detections if "RYZENFALL" in d.title)
    assert amd.cvss_score == 9.0  # CVSS3_SCORE/CVSS3_BASE du glossaire
    assert amd.scanner_severity in {"High", "Critical"}
    assert amd.cves[:1] == ["CVE-2018-8930"]
    assert amd.scan_date.tzinfo is not None
    assert len({d.host for d in result.detections}) == 7
    assert {d.port for d in result.detections} >= {None, 443, 8443}


def test_scan_xml():
    det = import_file(QUALYS / "qualys_infrascan_webgui_1.xml").detections[0]
    assert (det.host, det.hostname) == ("10.1.10.1", "host1.example.com")
    assert det.scanner_finding_id == "123168"
    assert det.scanner_severity == "Critical"
    assert len(det.cves) == 19
    assert det.cvss_score == 3.4  # CVSS3_BASE préféré à CVSS_BASE (10)
    assert det.scan_id == "scan/1222134912.63524"
    assert det.scan_name == "Report Title"
    assert det.scan_date == datetime(2019, 4, 2, 10, 14, 53, tzinfo=UTC)
    no_name = import_file(QUALYS / "qualys_infrascan_webgui_3.xml").detections[0]
    assert no_name.hostname == ""  # « No registered hostname »


def test_information_gathered_kept_on_request():
    result = import_file(QUALYS / "qualys_infrascan_webgui_multiple.xml", keep_log=True)
    assert len(result.detections) == 24
    assert "Info" in {d.scanner_severity for d in result.detections}


# --- « Scan Results » avec bloc de présentation ---------------------------------
# Pas d'export réel publiable : fichier construit d'après la mise en page documentée
# (bloc titre / société / paramètres, puis le tableau), avec des adresses RFC 5737.

SCAN_RESULTS = '''"Scan Results","12/01/2026 at 09:00:00 (GMT+0100)"

"Exemple SA","1 rue de l'Exemple","Paris","","France","75000"
"Launch Date","Active Hosts","Total Hosts","Type","Status","Reference","Scan Title"
"12/01/2026 at 08:00:00 (GMT+0100)","1","1","On demand","Finished","scan/1.2","Mensuel"

"IP","DNS","NetBIOS","OS","IP Status","QID","Title","Type","Severity","Port","Protocol",\
"FQDN","SSL","CVE ID","CVSS Base","CVSS3.1 Base","Solution","Results"
"192.0.2.10","srv.example.org","SRV","Linux","host scanned, found vuln","38739",\
"Deprecated SSH Cryptographic Settings","Vuln","3","22","tcp","","","CVE-2008-5161",\
"2.6 (AV:N/AC:H/Au:N/C:P/I:N/A:N)","3.7 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)",\
"Disable <B>CBC</B> ciphers.<P>","…"
"192.0.2.10","srv.example.org","SRV","Linux","host scanned, found vuln","45038",\
"Host Scan Time","Ig","1","","","","","","","","N/A","…"
'''


def test_scan_results_csv_with_report_header():
    df, warnings = read_csv_export(SCAN_RESULTS.encode())
    assert list(df.columns)[:3] == ["IP", "DNS", "NetBIOS"]
    assert any("ligne(s) de présentation" in w for w in warnings)
    result = import_file(SCAN_RESULTS.encode(), "scan.csv", scan_date=date(2026, 12, 1))
    assert result.adapter == "qualys"
    assert result.skipped == {"info_gathered": 1}
    det = result.detections[0]
    assert (det.port, det.protocol, det.cvss_score) == (22, "tcp", 3.7)
    assert det.solution == "Disable CBC ciphers."
    assert det.scan_date == datetime(2026, 12, 1, tzinfo=UTC)


def test_scan_results_without_date_is_flagged():
    result = import_file(SCAN_RESULTS.encode(), "scan.csv")
    assert any("ne contient pas de date de scan" in w for w in result.warnings)


def test_ordinary_csv_is_read_from_first_line():
    df, warnings = read_csv_export(b"a,b,c\n1,2,3\n4,5,6\n")
    assert list(df.columns) == ["a", "b", "c"] and len(df) == 2
    assert warnings == []


# --- cas limites -----------------------------------------------------------------

def test_fixed_and_duplicate_rows():
    csv = ("IP,QID,Title,Type,Severity,Port,Protocol,Vuln Status,Last Detected,CVE ID\n"
           "192.0.2.1,1,a,Vuln,4,443,tcp,Fixed,01/02/2026 10:00:00,CVE-2024-0001\n"
           "192.0.2.1,2,b,Vuln,4,443,tcp,Active,01/02/2026 10:00:00,CVE-2024-0002\n"
           "192.0.2.1,2,b,Vuln,4,443,tcp,Active,01/02/2026 10:00:00,CVE-2024-0003\n")
    result = import_file(csv.encode(), "t.csv")
    assert result.skipped == {"fixed": 1, "duplicate": 1}
    assert result.detections[0].cves == ["CVE-2024-0002", "CVE-2024-0003"]
    assert result.detections[0].scan_date == datetime(2026, 1, 2, 10, tzinfo=UTC)


@pytest.mark.parametrize("value, expected", [
    ("8.1 (AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H)", 8.1), ("10", 10.0), ("6,4", 6.4),
    ("", None), ("-", None)])
def test_parse_score(value, expected):
    assert parse_score(value) == expected


def test_parse_date_orders():
    assert parse_date("05/06/2021 07:08:28") == datetime(2021, 5, 6, 7, 8, 28, tzinfo=UTC)
    assert parse_date("05/06/2021 07:08", dayfirst=True) == datetime(2021, 6, 5, 7, 8,
                                                                     tzinfo=UTC)
    assert parse_date("2019-07-31T21:57:48Z") == datetime(2019, 7, 31, 21, 57, 48, tzinfo=UTC)


def test_plain_text():
    assert plain_text("A<P>B &amp; C<BR>D") == "A\nB & C\nD"


# --- sécurité XML : DTD déclarée tolérée, entités refusées ----------------------------

def test_declared_dtd_is_accepted_but_never_fetched():
    xml = (b'<?xml version="1.0"?><!DOCTYPE SCAN SYSTEM "file:///etc/passwd">'
           b'<SCAN value="scan/1"><IP value="192.0.2.5" name="h"><VULNS><CAT value="x">'
           b'<VULN number="1" severity="4"><TITLE>t</TITLE></VULN></CAT></VULNS></IP></SCAN>')
    result = import_file(xml, "scan.xml", scan_date=date(2026, 1, 1))
    assert result.ok, result.error
    assert result.detections[0].host == "192.0.2.5"


def test_entities_in_qualys_xml_are_refused():
    xxe = (b'<?xml version="1.0"?><!DOCTYPE SCAN [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           b'<SCAN value="&x;"/>')
    result = import_file(xxe, "scan.xml")
    assert not result.ok
    assert "refusé" in result.error
