"""Tests de fumée de l'interface Streamlit (sans navigateur, via AppTest)."""

from __future__ import annotations

import shutil
from datetime import date
from pathlib import Path

import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = Path(__file__).resolve().parents[1] / "src" / "priora" / "ui" / "app.py"


def _app():
    return AppTest.from_file(str(APP), default_timeout=120).run()


def _button(at, text):
    return next(b for b in at.button if text in b.label)


def test_app_starts_on_import_screen():
    at = _app()
    assert not at.exception
    assert at.session_state["screen"] == "import"
    assert not [b for b in at.button if b.label == "Analyser"]  # rien d'importé


def test_samples_then_results_views_and_report():
    at = _app()
    at.button(key="try-samples").click().run()
    assert not at.exception, at.exception
    _button(at, "Analyser").click().run()
    assert at.session_state["screen"] == "results"
    assert not at.exception, at.exception
    # trois vues : vulnérabilités (défaut), hôtes, évolution
    for view in ("hosts", "changes", "vulns"):
        at.session_state["results-view"] = view
        at.run()
        assert not at.exception, (view, at.exception)
    # filtres : KEV uniquement + détail par CVE
    at.toggle(key="f-kev").set_value(True).run()
    at.session_state["f-per-cve"] = True
    at.run()
    assert not at.exception
    at.session_state["screen"] = "report"
    at.run()
    assert not at.exception, at.exception


def test_results_without_data_invites_to_import():
    at = _app()
    at.session_state["screen"] = "results"
    at.run()
    assert not at.exception
    assert any("importer des exports" in i.value for i in at.info)


def test_switching_screens_keeps_files_and_filters():
    """Streamlit oublie les widgets non affichés : fichiers et filtres doivent survivre."""
    at = _app()
    scan = APP.parents[3] / "data" / "samples" / "openvas_ardoise_2026-11-18.csv"
    at.file_uploader[0].set_value([("scan.csv", scan.read_bytes(), "text/csv")]).run()
    assert not at.exception, at.exception
    assert len(at.session_state["vt"].uploads) == 1

    at.segmented_control(key="screen").set_value("results").run()
    at.toggle(key="f-kev").set_value(True).run()
    at.text_input(key="f-search").set_value("ard-dc").run()
    assert not at.exception, at.exception

    at.segmented_control(key="screen").set_value("import").run()
    assert len(at.session_state["vt"].uploads) == 1
    assert any("scan.csv" in m.value for m in at.markdown)

    at.segmented_control(key="screen").set_value("results").run()
    assert not at.exception, at.exception
    assert at.toggle(key="f-kev").value is True
    assert at.text_input(key="f-search").value == "ard-dc"


def test_remove_uploaded_file():
    at = _app()
    scan = APP.parents[3] / "data" / "samples" / "openvas_ardoise_2026-10-14.csv"
    at.file_uploader[0].set_value([("scan.csv", scan.read_bytes(), "text/csv")]).run()
    key = next(iter(at.session_state["vt"].uploads))
    at.button(key=f"rm:{key}").click().run()
    assert not at.session_state["vt"].uploads
    assert not [b for b in at.button if b.label == "Analyser"]


def test_settings_save_applies_and_writes_policy(tmp_path, monkeypatch):
    """« Enregistrer » applique les réglages et les écrit dans config/policy.yaml."""
    root = APP.parents[3]
    shutil.copytree(root / "config", tmp_path / "config")
    (tmp_path / "data").symlink_to(root / "data")
    monkeypatch.setenv("PRIORA_HOME", str(tmp_path))
    at = _app()
    at.button(key="open-settings").click().run()
    opened = at.session_state["settings_opened"]
    at.number_input(key=f"s-{opened}-high-cvss").set_value(9.5).run()
    at.button(key=f"s-{opened}-save").click().run()
    assert not at.exception, at.exception
    assert at.session_state["vt"].policy.rules.high.cvss_min == 9.5
    assert "cvss_min: 9.5" in (tmp_path / "config" / "policy.yaml").read_text(encoding="utf-8")


def test_real_file_replaces_samples_and_format_is_visible():
    """L'exemple n'est jamais mêlé à de vrais fichiers ; le format reconnu est affiché."""
    at = _app()
    at.button(key="try-samples").click().run()
    assert at.session_state["vt"].samples
    scan = APP.parents[3] / "data" / "samples" / "openvas_ardoise_2026-10-14.csv"
    at.file_uploader[0].set_value([("scan.csv", scan.read_bytes(), "text/csv")]).run()
    assert not at.exception, at.exception
    vt = at.session_state["vt"]
    assert not vt.samples and vt.sample_inventory is None
    assert len(vt.uploads) == 1
    key = next(iter(vt.uploads))
    assert at.selectbox(key=f"adapter:{key}").value == "openvas"  # hors de « Détails »
    assert not any(b.key == "try-samples" for b in at.button)  # plus proposé


def test_nessus_files_csv_and_xml():
    """Un .nessus est lu comme un CSV ; le CSV Nessus sans date demande la date du scan."""
    fixtures = APP.parents[3] / "tests" / "fixtures" / "nessus"
    at = _app()
    at.file_uploader[0].set_value([
        ("scan.nessus", (fixtures / "nessus_with_cvssv3.nessus").read_bytes(), "text/xml"),
        ("pro.csv", (fixtures / "nessus-template.csv").read_bytes(), "text/csv"),
    ]).run()
    assert not at.exception, at.exception
    uploads = {u.name: u for u in at.session_state["vt"].uploads.values()}
    xml, pro = uploads["scan.nessus"], uploads["pro.csv"]
    assert at.selectbox(key=f"adapter:{xml.key}").value == "nessus"
    assert len(xml.result.detections) == 25
    assert not any(w.key == f"scan-date:{xml.key}" for w in at.date_input)  # date fournie
    at.date_input(key=f"scan-date:{pro.key}").set_value(date(2026, 11, 2)).run()
    assert not at.exception, at.exception
    pro = at.session_state["vt"].uploads[pro.key]
    assert {d.scan_date.date() for d in pro.result.detections} == {date(2026, 11, 2)}


def test_qualys_xml_upload():
    fixture = APP.parents[3] / "tests" / "fixtures" / "qualys" / "Qualys_Sample_Report.xml"
    at = _app()
    at.file_uploader[0].set_value([("qualys.xml", fixture.read_bytes(), "text/xml")]).run()
    assert not at.exception, at.exception
    upload = next(iter(at.session_state["vt"].uploads.values()))
    assert at.selectbox(key=f"adapter:{upload.key}").value == "qualys"
    assert len(upload.result.detections) == 92


def test_samples_archive_contains_scans_and_inventory():
    import io
    import zipfile

    from priora.pipeline import samples_archive

    names = zipfile.ZipFile(io.BytesIO(samples_archive())).namelist()
    assert "priora-exemple/openvas_ardoise_2026-11-18.csv" in names
    assert "priora-exemple/inventaire_ardoise.csv" in names
    assert "priora-exemple/README.md" in names
