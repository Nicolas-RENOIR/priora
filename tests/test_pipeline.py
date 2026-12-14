"""Score d'hôte, dédoublonnage multi-sources, périmètre et comparaison de scans."""

from __future__ import annotations

from datetime import date

import pytest
from helpers import det, enrichment

from priora.adapters import import_file
from priora.models import Priority
from priora.pipeline import analyze, host_score, select_scope
from priora.scoring.compare import compare_scans, default_pair, scan_catalog, summarize
from priora.scoring.inventory import load_inventory
from priora.scoring.policy import Policy

P = Policy()
CVES_90 = [f"CVE-2025-{i:05d}" for i in range(1, 91)]


def test_detection_with_90_cves_counts_once_in_host_score():
    big = det(host="192.0.2.1", cves=CVES_90, cvss=9.8)
    single = det(host="192.0.2.2", cves=["CVE-2025-00001"], cvss=9.8)
    epss = dict.fromkeys(CVES_90, 0.5)
    a = analyze([big, single], P, enrichment(epss=epss), reference_date=date(2026, 12, 1))
    hosts = a.hosts.set_index("host")
    assert hosts.loc["192.0.2.1", "n_detections"] == 1
    assert hosts.loc["192.0.2.1", "n_cves"] == 90
    assert hosts.loc["192.0.2.1", "score"] == hosts.loc["192.0.2.2", "score"] == 6 * 2
    assert len(a.findings[a.findings.host == "192.0.2.1"]) == 90


def test_detection_priority_is_highest_of_its_cves():
    d = det(cves=["CVE-2025-00001", "CVE-2025-00002", "CVE-2025-00003"], cvss=7.5)
    a = analyze([d], P, enrichment(kev=["CVE-2025-00002"], epss={"CVE-2025-00001": 0.2}))
    row = a.detections.iloc[0]
    assert row.priority_level == Priority.URGENT
    assert row.reason.startswith("CVE-2025-00002 : dans KEV") and "[3 CVE]" in row.reason


def test_host_score_weighted_by_criticality(tmp_path):
    inv = tmp_path / "inv.csv"
    inv.write_text("host,role,criticality\n192.0.2.1,DC,3\n192.0.2.2,Lab,1\n")
    dets = [det(host=h, cves=["CVE-2025-00001"], cvss=9.8) for h in ("192.0.2.1", "192.0.2.2")]
    dets.append(det(host="192.0.2.3", cves=["CVE-2025-00001"], cvss=9.8))  # hors inventaire
    a = analyze(dets, P, enrichment(epss={"CVE-2025-00001": 0.5}), load_inventory(inv))
    hosts = a.hosts.set_index("host")
    # priorité intrinsèque Haute (poids 6), multipliée par la criticité
    assert hosts.loc["192.0.2.1", "score"] == 18
    assert hosts.loc["192.0.2.2", "score"] == 6
    assert hosts.loc["192.0.2.3", "score"] == 12 and not hosts.loc["192.0.2.3", "in_inventory"]
    assert a.hosts["host"].iloc[0] == "192.0.2.1"
    # la criticité 3 relève la priorité affichée
    assert a.detections.set_index("host").loc["192.0.2.1", "priority_level"] == Priority.URGENT


def test_host_score_formula():
    assert host_score([4, 3, 2, 1], 2, P) == (25 + 6 + 2 + 1) * 2


def test_dedup_same_host_cve_across_files_and_scanners():
    a1 = det(host="192.0.2.1", cves=["CVE-2021-44228"], scanner="openvas", scan_id="s1")
    a2 = det(host="192.0.2.1", cves=["CVE-2021-44228"], scanner="autre", scan_id="s2")
    other_host = det(host="192.0.2.2", cves=["CVE-2021-44228"], scanner="openvas", scan_id="s1")
    a = analyze([a1, a2, other_host], P, enrichment(kev=["CVE-2021-44228"]))
    findings = a.findings.set_index("host")
    assert len(a.findings) == 2  # jamais de fusion entre deux hôtes
    assert findings.loc["192.0.2.1", "scanners"] == "autre, openvas"
    assert findings.loc["192.0.2.1", "n_detections"] == 2
    assert findings.loc["192.0.2.2", "scanners"] == "openvas"
    # côté détections : même hôte + mêmes CVE => une seule détection pour le score
    assert len(a.detections[a.detections.host == "192.0.2.1"]) == 1


def test_same_file_imported_twice_is_deduplicated(openvas_dir):
    r1 = import_file(openvas_dir / "many_vuln.csv")
    r2 = import_file(openvas_dir / "many_vuln.csv", source_name="copie.csv")
    a = analyze([r1, r2], P, enrichment())
    assert len(a.all_detections) == 4 and len(a.detections) == 4


def test_overlapping_cve_on_two_detections_merges_at_finding_level():
    d1 = det(cves=["CVE-2021-41773", "CVE-2021-42013"], port=80)
    d2 = det(cves=["CVE-2021-41773"], port=8080)
    a = analyze([d1, d2], P, enrichment())
    assert len(a.detections) == 2
    row = a.findings.set_index("cve").loc["CVE-2021-41773"]
    assert row.n_detections == 2 and row.ports == "80/tcp, 8080/tcp"


def test_no_cve_detection_is_prioritized_not_dropped(openvas_dir):
    a = analyze([import_file(openvas_dir / "many_vuln.csv")], P, enrichment())
    creds = a.detections[a.detections.title.str.startswith("HTTP Brute Force")].iloc[0]
    assert creds.priority_level == Priority.HIGH and not creds.has_cve
    assert "sans CVE" in creds.reason
    assert a.detections.iloc[0].title == creds.title  # en tête du classement


def test_due_date_from_reference_date_not_scan_date():
    d = det(cves=["CVE-2025-00001"], cvss=9.8)
    a = analyze([d], P, enrichment(kev=["CVE-2025-00001"]), reference_date=date(2027, 1, 1))
    assert a.findings.iloc[0].due_date == date(2027, 1, 8)
    assert a.reference_date == date(2027, 1, 1)


def test_reference_date_defaults_to_today():
    a = analyze([det()], P, enrichment())
    assert a.reference_date == date.today()


def test_scope_keeps_latest_scan_per_host():
    old = det(host="192.0.2.1", cves=["CVE-2025-00001"], scan_id="old", day=1)
    new = det(host="192.0.2.1", cves=["CVE-2025-00002"], scan_id="new", day=20)
    only_old = det(host="192.0.2.9", cves=["CVE-2025-00003"], scan_id="old", day=1)
    scope = select_scope([old, new, only_old], latest_scan_only=True)
    assert {d.scan_id for d in scope if d.host == "192.0.2.1"} == {"new"}
    assert only_old in scope
    assert len(select_scope([old, new, only_old], latest_scan_only=False)) == 3


def test_compare_scans_statuses():
    s1 = [det(host="192.0.2.1", cves=["CVE-2020-0001"], scan_id="s1", day=1),
          det(host="192.0.2.1", cves=["CVE-2020-0002"], scan_id="s1", day=1),
          det(host="192.0.2.1", cves=[], oid="1.2.3.4", scan_id="s1", day=1),
          det(host="192.0.2.5", cves=["CVE-2020-0009"], scan_id="s1", day=1)]
    s2 = [det(host="192.0.2.1", cves=["CVE-2020-0002"], scan_id="s2", day=20),
          det(host="192.0.2.1", cves=["CVE-2020-0003"], scan_id="s2", day=20),
          det(host="192.0.2.1", cves=[], oid="1.2.3.4", scan_id="s2", day=20)]
    cmp = compare_scans(s1 + s2, ["s1"], ["s2"]).set_index("key")
    assert cmp.loc["CVE-2020-0001", "status"] == "fixed"
    assert cmp.loc["CVE-2020-0002", "status"] == "persistent"
    assert cmp.loc["CVE-2020-0003", "status"] == "new"
    assert cmp.loc["openvas:1.2.3.4", "status"] == "persistent"  # clé OID sans CVE
    # 192.0.2.5 absent du scan courant : ni corrigée ni persistante
    assert cmp.loc["CVE-2020-0009", "status"] == "not_rescanned"
    assert summarize(cmp.reset_index()) == {
        "new": 1, "persistent": 2, "fixed": 1, "not_rescanned": 1}


def test_scan_catalog_and_default_pair():
    dets = [det(scan_id="a", day=1), det(scan_id="b", day=15), det(scan_id="b", day=16)]
    catalog = scan_catalog(dets)
    assert list(catalog.scan_id) == ["a", "b"]
    assert default_pair(catalog) == (["a"], ["b"])
    assert default_pair(scan_catalog(dets[:1])) is None


@pytest.fixture
def samples_analysis():
    from priora.enrich import load_enrichment
    from priora.pipeline import load_samples
    from priora.scoring.policy import load_policy

    results, inventory = load_samples()
    return analyze(results, load_policy(), load_enrichment(), inventory)


def test_samples_end_to_end(samples_analysis):
    a = samples_analysis
    assert a.out_of_scope > 0  # le 1er scan sert à la comparaison
    assert len(a.hosts) == 22  # 21 hôtes OpenVAS + 1 vu seulement par le 2e scanner
    assert a.priority_counts["urgent"] > 0
    assert (a.findings.groupby(["host", "key"]).size() == 1).all()
    unknown = a.hosts.set_index("host").loc["198.51.100.99"]
    assert unknown.criticality == 2 and not unknown.in_inventory
    catalog = scan_catalog(a.all_detections)
    pair = default_pair(catalog)
    summary = summarize(compare_scans(a.all_detections, *pair))
    assert all(summary[s] > 0 for s in ("new", "persistent", "fixed", "not_rescanned"))
