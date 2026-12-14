"""Rapport HTML autonome, export CSV et CLI."""

from __future__ import annotations

import re
from datetime import date

from helpers import det, enrichment

from priora.cli import main
from priora.pipeline import analyze
from priora.report import available_reports, get_report
from priora.scoring.policy import Policy


def _analysis():
    dets = [
        det(host="192.0.2.1", cves=["CVE-2021-44228"], cvss=10.0, title="Log4Shell <script>"),
        det(host="192.0.2.1", cves=[], cvss=9.0, severity="High", title="Default credentials"),
        det(host="192.0.2.2", cves=["CVE-2024-0001"], cvss=5.0, title="Minor"),
    ]
    return analyze(dets, Policy(), enrichment(kev=["CVE-2021-44228"]),
                   reference_date=date(2026, 12, 1))


def test_registry_lists_html_and_csv():
    assert {"html", "csv"} <= set(available_reports())


def test_html_report_is_self_contained_and_complete():
    html = get_report("html").render(_analysis(), organization="Test").decode("utf-8")
    assert html.startswith("<!DOCTYPE html>")
    # aucune ressource externe : ni script, ni feuille de style, ni image distante
    assert "<script" not in html.lower()
    assert not re.search(r"""(src|href)\s*=\s*["']?https?:""", html, re.I)
    assert "<link" not in html.lower() and "@import" not in html
    for section in ("Résumé", "Répartition par priorité", "Hôtes les plus exposés",
                    "Vulnérabilités les plus importantes", "Annexe : politique",
                    "Délais cibles", "first.org/epss", "@media print"):
        assert section in html, section
    assert "08/12/2026" in html  # référence 01/12 + 7 j pour Urgente
    assert "Log4Shell &lt;script&gt;" in html  # échappement HTML


def test_html_report_handles_empty_analysis():
    a = analyze([], Policy(), enrichment())
    html = get_report("html").render(a).decode("utf-8")
    assert "Aucune détection à prioriser" in html


def test_csv_export_french_headers_and_bom():
    raw = get_report("csv").render(_analysis())
    assert raw.startswith("﻿".encode())
    header = raw.decode("utf-8-sig").splitlines()[0]
    assert header.startswith("Priorité,Échéance,Hôte")
    assert "Raison" in header


def test_cli_report_samples(tmp_path, capsys):
    out = tmp_path / "exemple.html"
    assert main(["report", "--samples", "-o", str(out), "--reference-date", "2026-12-01"]) == 0
    html = out.read_text(encoding="utf-8")
    assert "Ardoise Logistique" in html and "Évolution depuis le scan précédent" in html
    assert "Rapport écrit" in capsys.readouterr().out


def test_cli_report_on_files_csv_format(tmp_path, openvas_dir):
    out = tmp_path / "out.csv"
    code = main(["report", str(openvas_dir / "many_vuln.csv"), "--format", "csv", "-o", str(out)])
    assert code == 0 and out.read_bytes().startswith(b"\xef\xbb\xbf")


def test_cli_import_preview(openvas_dir, capsys):
    assert main(["import", str(openvas_dir / "report_using_openVAS.csv")]) == 0
    output = capsys.readouterr().out
    assert "1 détection" in output and "12 lignes « Log »" in output


def test_fictitious_report_is_flagged():
    flagged = get_report("html").render(_analysis(), fictitious=True).decode("utf-8")
    plain = get_report("html").render(_analysis()).decode("utf-8")
    assert "Exemple fictif" in flagged and "Exemple fictif" not in plain
