"""Écran ① Importer : dépôt des exports, exemple fictif, inventaire."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from priora.adapters import available_adapters, detect_format, import_dataframe, read_export
from priora.adapters.base import CsvReadError
from priora.models import ImportResult
from priora.pipeline import samples_archive
from priora.texts import t
from priora.ui import state
from priora.ui.components import heading, page_title, table

PREVIEW_COLUMNS = ["host", "hostname", "port", "protocol", "title", "severity", "cvss", "cves",
                   "finding_id", "scan_date"]


ICON_OK = ":green[:material/check_circle:]"
ICON_WARN = ":orange[:material/error:]"
ICON_PENDING = ":orange[:material/help:]"
ICON_ERROR = ":red[:material/cancel:]"


def _status_icon(result: ImportResult) -> str:
    if not result.ok:
        return ICON_ERROR
    return ICON_WARN if result.warnings or not result.detections else ICON_OK


def _summary_line(result: ImportResult, format_note: str = "") -> str:
    if not result.ok:
        return f":red[{t('ui.import.card_error')}]"
    parts = [t("ui.import.card_ok", detections=f"**{len(result.detections)}**")]
    skipped = sum(result.skipped.values())
    if skipped:
        parts.append(t("ui.import.card_skipped", n=skipped))
    if result.warnings:
        parts.append(f":orange[{t('ui.import.card_warnings', n=len(result.warnings))}]")
    if format_note:
        parts.append(f":gray[{format_note}]")
    return " · ".join(parts)


def _details(result: ImportResult, df: pd.DataFrame | None = None) -> None:
    if not result.ok:
        st.error(t("ui.import.error", error=result.error))
        if df is not None:
            st.caption(t("ui.import.columns_found") + " : " + ", ".join(df.columns))
        return
    st.caption(t("ui.import.summary", detections=len(result.detections), rows=result.rows_read))
    for reason, count in result.skipped.items():
        st.caption("• " + t("ui.import.skipped", count=count, reason=t(f"skip_reason.{reason}")))
    for warning in result.warnings:
        st.warning(warning, icon=":material/warning:")
    if result.detections:
        rows = [{
            "host": d.host, "hostname": d.hostname, "port": d.port, "protocol": d.protocol,
            "title": d.title, "severity": d.scanner_severity, "cvss": d.cvss_score,
            "cves": ", ".join(d.cves[:4]) + (f" … (+{len(d.cves) - 4})" if len(d.cves) > 4 else ""),
            "finding_id": d.scanner_finding_id, "scan_date": d.scan_date,
        } for d in result.detections[:20]]
        st.caption(t("ui.import.preview"))
        table(pd.DataFrame(rows), PREVIEW_COLUMNS, key=f"preview-{id(result)}")


def _card_header(remove_key: str, on_remove, args=()):
    """Ligne de titre d'une carte : texte à gauche, bouton « Retirer » à droite."""
    c1, c2 = st.columns([5.4, 0.9], vertical_alignment="center")  # aligné sur les cartes
    c2.button(t("ui.import.remove"), key=remove_key, on_click=on_remove, args=args,
              icon=":material/close:", type="tertiary", width="stretch")
    return c1.empty()


def _read(upload: state.UploadedScan) -> None:
    """Lit le CSV une seule fois (le résultat reste en session)."""
    if upload.frame is None and upload.read_error is None:
        try:
            upload.frame, upload.read_warnings = read_export(upload.data)
        except CsvReadError as exc:
            upload.read_error = str(exc)


def _upload_card(upload: state.UploadedScan) -> None:
    s = state.session()
    key = upload.key
    _read(upload)
    with st.container(border=True, key=f"vt-file-{key}"):
        c1, c2, c3 = st.columns([3.2, 2.2, 0.9], vertical_alignment="center")
        header = c1.empty()
        c3.button(t("ui.import.remove"), key=f"rm:{key}", on_click=state.remove_upload,
                  args=(key,), icon=":material/close:", type="tertiary", width="stretch")
        if upload.read_error:
            header.markdown(f"{ICON_ERROR} **{upload.name}**  \n:red[{upload.read_error}]")
            return
        df = upload.frame
        detected = detect_format(df)
        adapters = available_adapters()
        names = list(adapters)
        choice = c2.selectbox(
            t("ui.import.adapter_label"), names, key=f"adapter:{key}",
            index=names.index(detected) if detected in names else None,
            format_func=lambda n: adapters[n].label, placeholder=t("ui.common.choose"),
            label_visibility="collapsed")
        if choice is None:
            header.markdown(f"{ICON_PENDING} **{upload.name}**  \n"
                            f":orange[{t('ui.import.format_unknown')}]")
            upload.result = None
            return
        hook = getattr(adapters[choice], "streamlit_options", None)
        options = hook(key, df) if hook else {}
        if options is None:  # l'adaptateur attend encore un réglage (ex. correspondance)
            header.markdown(f"{ICON_PENDING} **{upload.name}**  \n"
                            f":orange[{t('ui.import.mapping_pending')}]")
            upload.result = None
            return
        cache_key = (choice, s.keep_log, repr(sorted(options.items())))
        if upload.result is None or upload.cache_key != cache_key:
            result = import_dataframe(df, upload.name, choice, keep_log=s.keep_log, **options)
            result.warnings = upload.read_warnings + result.warnings
            upload.result, upload.cache_key = result, cache_key
        note = t("ui.import.format_auto" if choice == detected else "ui.import.format_manual")
        header.markdown(f"{_status_icon(upload.result)} **{upload.name}**  \n"
                        f"{_summary_line(upload.result, note)}")
        with st.expander(t("ui.import.details"), expanded=not upload.result.ok):
            _details(upload.result, df)


def _samples_card() -> None:
    s = state.session()
    with st.container(border=True, key="vt-file-samples"):
        header = _card_header("remove-samples", state.remove_samples)
        detections = sum(len(r.detections) for r in s.samples)
        header.markdown(f":violet[:material/science:] **{t('ui.import.samples_name')}**  \n"
                        f"{len(s.samples)} fichiers · "
                        f"{t('ui.import.card_ok', detections=f'**{detections}**')}  \n"
                        f":gray[{t('ui.import.samples_note')}]")
        with st.expander(t("ui.import.details")):
            for result in s.samples:
                st.markdown(f"**{result.source_name}** — {_summary_line(result)}")
                _details(result)


@st.dialog(t("ui.import.inventory_name"), width="large")
def _inventory_dialog() -> None:
    inventory = state.active_inventory()
    st.caption(t("ui.import.inventory_help", default=state.session().policy.criticality.default))
    if inventory and inventory.entries:
        inv_df = pd.DataFrame([vars(e) for e in inventory.entries.values()])
        table(inv_df, ["host", "role", "criticality"], key="inventory-table", height=420)


def _inventory() -> None:
    """Inventaire des hôtes : une ligne discrète, comme une carte de fichier."""
    s = state.session()
    inventory = state.active_inventory()
    count = len(inventory.entries) if inventory else 0
    loaded = inventory is not None
    with st.container(border=True, key="vt-inventory" if loaded else "vt-inventory-empty"):
        c1, c2 = st.columns([3.2, 3.1], vertical_alignment="center")
        if not loaded:
            c1.markdown(f":gray[:material/dns:] **{t('ui.import.inventory_name')}** "
                        f":gray-badge[{t('ui.import.inventory_optional')}]  \n"
                        f":gray[{t('ui.import.inventory_short')}]")
            widget_key = f"inventory-{st.session_state.get('inventory_key', 0)}"
            c2.file_uploader(t("ui.import.inventory_uploader"), type=["csv"], key=widget_key,
                             label_visibility="collapsed",
                             on_change=state.add_inventory, args=(widget_key,))
            return
        if state.is_demo():  # inventaire de l'exemple, en lecture seule
            name, icon = t("ui.import.inventory_samples_name"), ":violet[:material/dns:]"
        else:
            name, icon = s.inventory.source_name.rsplit(":", 1)[0], ":green[:material/dns:]"
        c1.markdown(f"{icon} **{name}**  \n" + t("ui.import.inventory_loaded", n=count))
        with c2.container(horizontal=True, horizontal_alignment="right", gap="small"):
            if count and st.button(t("ui.import.inventory_view"), key="view-inventory",
                                   icon=":material/table_rows:", type="tertiary"):
                _inventory_dialog()
            if not state.is_demo():
                st.button(t("ui.import.remove"), key="rm-inventory",
                          on_click=state.remove_inventory, icon=":material/close:",
                          type="tertiary")
    for warning in inventory.warnings:
        st.warning(warning, icon=":material/warning:")


def _samples_offer() -> None:
    """Écran vide : proposer l'exemple, discrètement, sous la zone de dépôt."""
    with st.container(horizontal=True, vertical_alignment="center", gap="small",
                      key="vt-samples-offer"):
        st.caption(t("ui.import.samples_prompt"))
        st.button(t("ui.import.try_samples"), help=t("ui.import.samples_help"),
                  on_click=state.load_sample_data, icon=":material/science:", type="tertiary",
                  key="try-samples")
        st.download_button(t("ui.import.samples_download"), samples_archive(),
                           file_name="priora-exemple.zip", mime="application/zip",
                           help=t("ui.import.samples_download_help"), type="tertiary",
                           icon=":material/download:", key="dl-samples")


def render() -> None:
    s = state.session()
    page_title(t("ui.import.title"))

    widget_key = f"uploader-{st.session_state.get('uploader_key', 0)}"
    has_files = bool(s.uploads or s.samples)
    with st.container(key="vt-drop-compact" if has_files else "vt-drop"):
        st.file_uploader(t("ui.import.uploader"), type=["csv", "txt", "nessus", "xml"],
                         accept_multiple_files=True, label_visibility="collapsed", key=widget_key,
                         on_change=state.add_uploads, args=(widget_key,))
    notice = st.session_state.pop("vt_notice", None)
    if notice:
        st.toast(notice, icon=":material/info:")
    if not has_files:
        _samples_offer()
    else:
        heading(t("ui.import.files"))
    for upload in list(s.uploads.values()):
        _upload_card(upload)
    if s.samples:
        _samples_card()

    if not has_files:
        return
    _inventory()

    total = sum(len(r.detections) for r in state.import_results())
    if not total:
        return
    st.write("")
    c1, c2, c3 = st.columns([2, 1, 3], vertical_alignment="center")
    c1.button(t("ui.import.continue"), type="primary", on_click=state.go, args=("results",),
              icon=":material/arrow_forward:", width="stretch")
    c2.button(t("ui.import.clear"), on_click=state.clear_all, width="stretch")
    c3.caption(t("ui.import.ready", n=total))
