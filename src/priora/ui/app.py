"""Point d'entrée Streamlit : ``streamlit run src/priora/ui/app.py``.

Trois écrans : ① Importer → ② Résultats → ③ Rapport ; paramètres dans une fenêtre ⚙.
"""

from __future__ import annotations

from html import escape

import streamlit as st

from priora.config import load_sources
from priora.texts import t
from priora.ui import screen_import, screen_report, screen_results, state
from priora.ui.components import footer, inject_css
from priora.ui.settings_dialog import open_settings

SCREENS = {"import": screen_import, "results": screen_results, "report": screen_report}
STALE_DAYS = 7


def header():
    """Barre du haut, fixe au défilement : marque, étapes, état des données, réglages.

    Renvoie l'emplacement de l'indicateur de données, rempli après l'écran (qui
    peut ajouter ou retirer des fichiers pendant son rendu).
    """
    with st.container(key="vt-header"):
        c1, c2, c3 = st.columns([3.3, 4, 2.7], vertical_alignment="center")
        c1.html(f'<div class="vt-brand"><div class="vt-logo"></div>'
                f'<div><b>{escape(t("app.name"))}</b>'
                f'<span>{escape(t("ui.tagline"))}</span></div></div>')
        with c2.container(key="vt-nav"):
            st.segmented_control("navigation", list(SCREENS), key="screen", required=True,
                                 format_func=lambda k: t(f"ui.nav.{k}"),
                                 on_change=state.on_navigate,
                                 label_visibility="collapsed", width="stretch")
        with c3.container(horizontal=True, horizontal_alignment="right",
                          vertical_alignment="center", gap="small", key="vt-actions"):
            status = st.empty()
            if st.button(t("ui.settings_button"), icon=":material/tune:", type="tertiary",
                         key="open-settings"):
                open_settings()
    return status


def data_status(slot) -> None:
    s = state.session()
    if state.is_demo():
        slot.html(f'<span class="vt-status demo" title="{escape(t("ui.header.demo_help"))}">'
                  f'<i></i>{escape(t("ui.header.demo"))}</span>')
        return
    files = sum(1 for u in s.uploads.values() if u.result and u.result.ok)
    if files:
        slot.html(f'<span class="vt-status on"><i></i>'
                  f'{escape(t("ui.header.loaded", n=files))}</span>')
    else:
        slot.html(f'<span class="vt-status"><i></i>{escape(t("ui.header.empty"))}</span>')


def freshness() -> None:
    """Pied de page : une ligne par flux public (lien et date des données), puis la
    garantie de confidentialité."""
    statuses = state.current_enrichment().statuses
    sources = load_sources()
    lines = []
    for name, feed in (("kev", sources.kev), ("epss", sources.epss)):
        status = statuses.get(name)
        when = status.data_date.strftime("%d/%m/%Y") if status and status.data_date else "?"
        label = escape(t(f"ui.footer.{name}"))
        link = (f'<a href="{escape(feed.page)}" target="_blank" rel="noopener noreferrer">'
                f"{label}</a>" if feed.page else label)
        line = f"{link} · {escape(t('ui.footer.data_date', date=when))}"
        age = status.age_days() if status else None
        if age is not None and age > STALE_DAYS:
            line += f' · <span class="warn">⚠ {escape(t("ui.stale", days=STALE_DAYS))}</span>'
        lines.append(line)
    lines.append(escape(t("ui.privacy")))
    footer("<br>".join(lines))


def main() -> None:
    st.set_page_config(page_title=t("ui.page_title"), page_icon="🛡️", layout="wide",
                       initial_sidebar_state="collapsed")
    inject_css()
    state.session()
    st.session_state.setdefault("screen", "import")
    status = header()
    SCREENS[st.session_state.get("screen") or "import"].render()
    data_status(status)
    freshness()


main()
