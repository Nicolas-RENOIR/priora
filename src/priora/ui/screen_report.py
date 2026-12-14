"""Écran ③ Rapport : réglages, téléchargement et aperçu."""

from __future__ import annotations

from datetime import date
from html import escape

import streamlit as st
import streamlit.components.v1 as components

from priora.report import available_reports
from priora.texts import t
from priora.ui import state
from priora.ui.components import page_title


def _render(fmt: str, organization: str) -> bytes:
    """Rendu mis en cache dans la session tant que l'analyse et les réglages ne changent pas."""
    key = (state.analysis_signature(), fmt, organization)
    cached = st.session_state.get("vt_report")
    if cached and cached[0] == key:
        return cached[1]
    report = available_reports()[fmt]()
    options = ({"organization": organization, "fictitious": state.is_demo()}
               if fmt == "html" else {})
    content = report.render(state.analysis(), **options)
    st.session_state["vt_report"] = (key, content)
    return content


def render() -> None:
    page_title(t("ui.report.title"), t("ui.report.intro"))
    analysis = state.analysis()
    if analysis is None:
        st.info(t("ui.common.no_data"), icon=":material/upload_file:")
        st.button(t("ui.common.go_import"), on_click=state.go, args=("import",), key="report-go")
        return
    # HTML en premier : c'est le rapport à partager ; les autres formats suivent
    reports = dict(sorted(available_reports().items(), key=lambda kv: kv[0] != "html"))
    default_org = "Ardoise Logistique (exemple fictif)" if state.session().samples else ""
    with st.container(border=True, key="vt-export"):
        c1, c2, c3 = st.columns([3, 2, 1.4], vertical_alignment="bottom")
        html_chosen = st.session_state.get("rep-fmt", "html") == "html"
        organization = c1.text_input(t("ui.report.organization"), default_org, key="rep-org",
                                     placeholder=t("ui.report.organization_hint"),
                                     disabled=not html_chosen,
                                     help=None if html_chosen else t("ui.report.organization_csv"))
        fmt = c2.selectbox(t("ui.report.format"), list(reports),
                           format_func=lambda n: reports[n].label, key="rep-fmt")
        report = reports[fmt]
        content = _render(fmt, organization)
        file_name = f"priora-{date.today().isoformat()}.{report.extension}"
        c3.download_button(t("ui.report.download"), content, type="primary", width="stretch",
                           file_name=file_name, mime=report.media_type,
                           icon=":material/download:")
    if fmt == "html":
        # aperçu présenté comme une feuille posée sur un fond gris
        with st.container(key="vt-preview"):
            st.html(f'<div class="vt-preview-head"><b>{escape(t("ui.report.preview"))}</b>'
                    f"<span>{escape(file_name)}</span></div>")
            components.html(content.decode("utf-8"), height=900, scrolling=True)
