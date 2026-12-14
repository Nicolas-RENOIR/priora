"""Composants visuels partagés : styles, chiffres clés, répartition, tableaux."""

from __future__ import annotations

from html import escape
from string import Template
from urllib.parse import quote

import pandas as pd
import streamlit as st

from priora.models import Priority
from priora.report.csv_export import to_csv_bytes
from priora.report.html import PRIORITY_COLORS
from priora.texts import t

#: libellés des priorités, de la plus urgente à la moins urgente
PRIORITY_LABELS = [p.label for p in sorted(Priority, reverse=True)]
#: pastilles du tableau : mêmes couleurs, jaune un peu plus clair pour que Streamlit
#: y écrive le libellé en sombre (lisible) plutôt qu'en blanc
BADGE_COLORS = {**PRIORITY_COLORS, Priority.MEDIUM: "#f2bd1d"}
PRIORITY_HEX = [BADGE_COLORS[p] for p in sorted(Priority, reverse=True)]

CSS = Template("""
<style>
  /* Page plus aérée, sans chrome superflu */
  .block-container { padding-top: 0; padding-bottom: 1rem; max-width: 1280px; }
  /* pied de page collé en bas, même quand la page est courte */
  [data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] {
    min-height: calc(100vh - 1rem); }
  [data-testid="stElementContainer"]:has(.vt-foot) { margin-top: auto; }
  [data-testid="stHeader"] { display: none; }
  [data-testid="stMain"] { overflow-x: hidden; }
  /* Barre du haut : reste visible au défilement, fond translucide sur toute la largeur */
  [data-testid="stLayoutWrapper"]:has(> .st-key-vt-header) { position: sticky; top: 0;
    z-index: 990; margin-bottom: .6rem; }
  .st-key-vt-header { position: relative; padding: .7rem 0; }
  .st-key-vt-header::before { content: ""; position: absolute; top: 0; bottom: 0; z-index: -1;
    left: calc(50% - 50vw); right: calc(50% - 50vw); background: rgba(255,255,255,.86);
    backdrop-filter: saturate(180%) blur(12px); -webkit-backdrop-filter: saturate(180%) blur(12px);
    border-bottom: 1px solid #e6e8eb; }
  .vt-brand { display: flex; align-items: center; gap: .7rem; min-width: 0; }
  .vt-logo { flex: none; width: 38px; height: 38px; border-radius: 11px;
    background: url("$logo") center / 21px no-repeat,
                linear-gradient(135deg, #2f7fdc 0%, #0f4a96 100%);
    box-shadow: 0 4px 12px rgba(15,74,150,.28), inset 0 1px 0 rgba(255,255,255,.25); }
  .vt-brand b { display: block; font-size: 1.15rem; letter-spacing: -0.02em; color: #191919;
    line-height: 1.2; font-weight: 700; }
  .vt-brand span { display: block; color: #6b7280; font-size: .78rem; line-height: 1.3;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  /* Sélecteurs segmentés : piste grise, choix actif en « carte » blanche */
  [data-testid="stButtonGroup"]
    [role="radiogroup"]:has(> button[data-variant="segmented_control"]) {
    background: #eef0f3; border-radius: 999px; padding: 4px; gap: 4px; flex-wrap: nowrap;
    width: fit-content; }
  button[data-variant="segmented_control"] { border: none !important;
    border-radius: 999px !important;
    background: transparent !important; color: #4b5563 !important; min-height: 34px;
    padding: 0 1rem; transition: background .15s ease, color .15s ease, box-shadow .15s ease; }
  button[data-variant="segmented_control"]:hover { background: rgba(255,255,255,.65) !important;
    color: #191919 !important; }
  button[data-variant="segmented_control"] p { font-weight: 550; }
  button[data-variant="segmented_control"][aria-checked="true"] { background: #fff !important;
    color: #0f4a96 !important;
    box-shadow: 0 1px 2px rgba(16,24,40,.08), 0 2px 8px rgba(16,24,40,.08); }
  /* Navigation : pleine largeur, étapes numérotées */
  .st-key-vt-nav [role="radiogroup"] { counter-reset: step; width: 100% !important; }
  .st-key-vt-nav button[role="radio"] { flex: 1 1 0; min-height: 38px; }
  .st-key-vt-nav button[role="radio"] p { font-size: .93rem; }
  .st-key-vt-nav button[role="radio"] p::before { counter-increment: step; content: counter(step);
    display: inline-grid; place-items: center; width: 20px; height: 20px; margin-right: .5rem;
    border-radius: 50%; font-size: .72rem; font-weight: 700; background: #d7dbe1; color: #4b5563;
    font-variant-numeric: tabular-nums; vertical-align: 1px; line-height: 1; }
  .st-key-vt-nav button[aria-checked="true"] p::before { background: #0f4a96; color: #fff; }
  /* Indicateur de données et bouton de réglages */
  .vt-status { display: inline-flex; align-items: center; gap: .45rem; white-space: nowrap;
    font-size: .8rem; color: #6b7280; padding: .3rem .7rem; border-radius: 999px;
    border: 1px solid #e3e5e8; background: #fff; }
  .vt-status i { width: 7px; height: 7px; border-radius: 50%; background: #c4c9d1; }
  .vt-status.on { color: #191919; }
  .vt-status.on i { background: #1f9d55; box-shadow: 0 0 0 3px rgba(31,157,85,.15); }
  .vt-status.demo { color: #6b3fa0; border-color: #d9c9ef; background: #faf6ff; }
  .vt-status.demo i { background: #7c4dcc; box-shadow: 0 0 0 3px rgba(124,77,204,.15); }
  .st-key-vt-samples-offer { margin-top: -.4rem; }
  .st-key-vt-samples-offer > div { flex: none; width: auto !important; align-self: center; }
  .st-key-vt-samples-offer [data-testid="stCaptionContainer"],
  .st-key-vt-samples-offer [data-testid="stCaptionContainer"] p { margin: 0; padding: 0;
    line-height: 1.6; }
  .st-key-vt-actions > div { flex: none; width: auto !important; }
  .st-key-open-settings button { border-radius: 999px; padding: .3rem .8rem; color: #374151; }
  .st-key-open-settings button:hover { background: #eef0f3; color: #0f4a96; }
  .vt-h { font-size: 1.05rem; font-weight: 650; margin: .6rem 0 .2rem; }
  .vt-title { font-size: 1.6rem; font-weight: 650; letter-spacing: -0.015em;
    margin: .2rem 0 .1rem; }
  .vt-sub { color: #5c5c5c; margin-bottom: 1rem; }
  /* Chiffres clés */
  .vt-kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: .8rem;
    margin: .4rem 0 1rem; }
  .vt-kpi { background: #f6f7f9; border-radius: 12px; padding: .9rem 1.1rem; }
  .vt-kpi .v { font-size: 2rem; font-weight: 650; line-height: 1.1;
               font-variant-numeric: tabular-nums; color: #191919; }
  .vt-kpi .l { font-size: .9rem; color: #191919; font-weight: 600; margin-top: .15rem; }
  .vt-kpi .s { font-size: .8rem; color: #5c5c5c; }
  .vt-kpi.accent .l::before { content: ""; display: inline-block; width: 8px; height: 8px;
    border-radius: 50%; background: var(--accent); margin-right: .4rem; vertical-align: .08em; }
  /* Barre de répartition : segments séparés par 2px, extrémités arrondies */
  .vt-dist { margin: .2rem 0 1.2rem; }
  .vt-dist .cap { font-size: .85rem; color: #5c5c5c; margin-bottom: .35rem; }
  .vt-bar { display: flex; gap: 2px; height: 12px; }
  .vt-bar div { height: 100%; min-width: 3px; }
  .vt-bar div:first-child { border-radius: 4px 0 0 4px; }
  .vt-bar div:last-child { border-radius: 0 4px 4px 0; }
  .vt-legend { display: flex; flex-wrap: wrap; gap: 1.2rem; margin-top: .45rem; font-size: .88rem; }
  .vt-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px;
                 margin-right: .4rem; vertical-align: baseline; }
  .vt-legend b { font-variant-numeric: tabular-nums; }
  .vt-legend span { color: #5c5c5c; }
  /* Fiche détail */
  .vt-reason { background: #f6f7f9; border-left: 3px solid #0f4a96; border-radius: 6px;
               padding: .6rem .9rem; margin: .3rem 0 .6rem; }
  .vt-chip { display: inline-block; border: 1px solid #c9ced6; border-radius: 999px;
             padding: 0 .55rem; margin: 0 .3rem .3rem 0; font-size: .8rem;
             font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .vt-foot { color: #5c5c5c; font-size: .8rem; line-height: 1.7; margin-top: 2.5rem;
             padding-top: .8rem; border-top: 1px solid #e3e5e8; }
  .vt-foot a { color: #374151; font-weight: 600; text-decoration: none;
               border-bottom: 1px solid #c9ced6; }
  .vt-foot a:hover { color: #0f4a96; border-color: #0f4a96; }
  .vt-foot .warn { color: #9a3b00; }
  /* Zones de dépôt : textes en français (Streamlit les affiche en anglais) */
  [data-testid="stFileUploaderDropzoneInstructions"] span { display: none; }
  [data-testid="stFileUploaderDropzoneInstructions"] > div::after {
    content: $drop_hint_small; display: block; font-size: .85rem; color: #6b7280; }
  [data-testid="stFileUploaderDropzone"] button p { font-size: 0; }
  [data-testid="stFileUploaderDropzone"] button p::after { content: $drop_button;
    font-size: .9rem; }
  /* Zone de dépôt principale : grand rectangle centré */
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzone"] { min-height: 220px;
    flex-direction: column; justify-content: center; align-items: center; gap: .9rem;
    border: 1.5px dashed #b8c2cf; border-radius: 16px; background: #f8fafc; text-align: center;
    transition: border-color .15s ease, background .15s ease; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzone"]:hover { border-color: #2370cd;
    background: #f2f7fd; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzone"]::before { content: ""; order: 0;
    width: 52px; height: 52px; border-radius: 15px;
    background: url("$upload_icon") center / 26px no-repeat, #e6effb; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzoneInstructions"] { order: 1;
    flex: none; width: 100%; margin: 0; display: flex; justify-content: center; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzoneInstructions"] > div {
    display: block; text-align: center; margin: 0; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzone"] > span { order: 2; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzoneInstructions"] > div::before {
    content: $drop_title; display: block; font-size: 1.05rem; font-weight: 600; color: #191919; }
  [class*="st-key-vt-drop"] [data-testid="stFileUploaderDropzoneInstructions"] > div::after {
    content: $drop_hint; margin-top: .2rem; }
  /* Une fois des fichiers chargés, la zone de dépôt se réduit à une ligne */
  .st-key-vt-drop-compact [data-testid="stFileUploaderDropzone"] { min-height: 0;
    flex-direction: row; justify-content: flex-start; gap: 1rem; padding: .8rem 1.1rem;
    border-radius: 12px; text-align: left; }
  .st-key-vt-drop-compact [data-testid="stFileUploaderDropzone"]::before { width: 38px;
    height: 38px; border-radius: 11px; background-size: 20px; flex: none; }
  .st-key-vt-drop-compact [data-testid="stFileUploaderDropzoneInstructions"] { flex: 1;
    justify-content: flex-start; }
  .st-key-vt-drop-compact [data-testid="stFileUploaderDropzoneInstructions"] > div {
    text-align: left; }
  .st-key-vt-drop-compact [data-testid="stFileUploaderDropzoneInstructions"] > div::before {
    content: $drop_more; font-size: .95rem; }
  .st-key-vt-drop-compact [data-testid="stFileUploaderDropzoneInstructions"] > div::after {
    font-size: .8rem; margin-top: 0; }
  /* Inventaire : ligne en pointillés tant qu'il n'est pas chargé */
  .st-key-vt-inventory, .st-key-vt-inventory-empty { border-radius: 12px; }
  .st-key-vt-inventory-empty { border-style: dashed; background: #fafbfc; }
  .st-key-vt-inventory-empty [data-testid="stFileUploaderDropzone"] { padding: .55rem .8rem;
    background: #fff; border: 1px dashed #c9d1dc; border-radius: 10px; }
  .st-key-vt-inventory-empty [data-testid="stFileUploaderDropzoneInstructions"] { order: 1;
    flex: 1; }
  .st-key-vt-inventory-empty [data-testid="stFileUploaderDropzone"] > span { order: 2; }
  .st-key-vt-inventory-empty [data-testid="stFileUploaderDropzone"]:hover {
    border-color: #2370cd; }
  /* Écran Rapport : réglages dans une carte, aperçu comme une feuille sur fond gris */
  .st-key-vt-export { padding: 1rem 1.2rem 1.1rem; border-radius: 14px; }
  .st-key-vt-preview { background: #eef0f3; border-radius: 16px; padding: .9rem 1.6rem 1.6rem;
    margin-top: .8rem; gap: .7rem; }
  .vt-preview-head { display: flex; justify-content: space-between; align-items: baseline;
    font-size: .82rem; color: #6b7280; }
  .vt-preview-head b { color: #374151; font-weight: 600; }
  .vt-preview-head span { font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: .76rem; }
  .st-key-vt-preview iframe { background: #fff; border-radius: 10px;
    box-shadow: 0 1px 3px rgba(16,24,40,.08), 0 10px 28px rgba(16,24,40,.10); }
  /* Cartes de fichiers (Importer) */
  [class*="st-key-vt-file-"] { border-radius: 12px; transition: border-color .15s; }
  [class*="st-key-vt-file-"]:hover { border-color: #b9c3d0; }
  [class*="st-key-vt-file-"] [data-testid="stExpander"] details { border: none;
    background: #f6f7f9; border-radius: 8px; }
  [class*="st-key-vt-file-"] [data-testid="stExpander"] summary { padding: .35rem .8rem;
    color: #5c5c5c; font-size: .88rem; }
  [class*="st-key-vt-file-"] [data-testid="stExpander"] summary:hover { color: #0f4a96; }
  [class*="st-key-rm"] button:hover, .st-key-remove-samples button:hover { color: #b42318; }
  /* Filtres (Résultats) : pastilles, interrupteur et recherche sur une ligne */
  .st-key-vt-filters [data-testid="stHorizontalBlock"] { align-items: center; }
  .st-key-vt-filters [data-testid="stCheckbox"] { justify-content: center; }
  @media (max-width: 900px) { .vt-kpis { grid-template-columns: repeat(2, 1fr); } }
</style>
""")


def _svg_uri(body: str, stroke: str) -> str:
    """Icône SVG (24×24, trait) en URI ``data:`` : st.html retire les balises <svg>."""
    svg = (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' "
           f"stroke='{stroke}' stroke-width='2' stroke-linecap='round' "
           f"stroke-linejoin='round'>{body}</svg>")
    return "data:image/svg+xml," + quote(svg, safe="/:=' ")


def _css_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


#: bouclier coché (logo) et flèche de dépôt
LOGO = _svg_uri("<path d='M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6l7-3z'/>"
                "<path d='M8.8 12.2l2.2 2.2 4.2-4.4'/>", "white")
UPLOAD_ICON = _svg_uri("<path d='M12 15V4'/><path d='M7.5 8.5 12 4l4.5 4.5'/>"
                       "<path d='M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15'/>",
                       "#2370cd")


def inject_css() -> None:
    size = st.get_option("server.maxUploadSize")
    st.html(CSS.substitute(
        logo=LOGO, upload_icon=UPLOAD_ICON,
        drop_title=_css_string(t("ui.import.drop_title")),
        drop_more=_css_string(t("ui.import.drop_more")),
        drop_hint=_css_string(t("ui.import.drop_hint", size=size)),
        drop_hint_small=_css_string(t("ui.import.drop_hint_small", size=size)),
        drop_button=_css_string(t("ui.import.drop_button"))))


def page_title(title: str, subtitle: str = "") -> None:
    sub = f'<div class="vt-sub">{escape(subtitle)}</div>' if subtitle else ""
    st.html(f'<div class="vt-title">{escape(title)}</div>{sub}')


def kpi_cards(items: list[tuple]) -> None:
    """items : (valeur, libellé, sous-titre[, couleur d'accent])."""
    cards = []
    for v, label, sub, *accent in items:
        style = f' style="--accent: {accent[0]}"' if accent else ""
        cards.append(f'<div class="vt-kpi{" accent" if accent else ""}"{style}>'
                     f'<div class="v">{escape(str(v))}</div><div class="l">{escape(label)}</div>'
                     f'<div class="s">{escape(sub)}</div></div>')
    cards = "".join(cards)
    st.html(f'<div class="vt-kpis">{cards}</div>')


def distribution_bar(counts: dict[str, int]) -> None:
    """Barre empilée des priorités, avec légende chiffrée (l'étiquette porte le sens)."""
    total = sum(counts.values()) or 1
    segments, legend = [], []
    for p in sorted(Priority, reverse=True):
        n = counts.get(p.key, 0)
        color = PRIORITY_COLORS[p]
        pct = 100 * n / total
        if n:
            segments.append(f'<div style="flex: {n}; background: {color}" '
                            f'title="{escape(p.label)} : {n} ({pct:.0f} %)"></div>')
        legend.append(f'<div><i style="background: {color}"></i>{escape(p.label)} '
                      f'<b>{n}</b> <span>({pct:.0f} %)</span></div>')
    st.html(f'<div class="vt-dist"><div class="cap">{escape(t("ui.results.distribution"))}</div>'
            f'<div class="vt-bar">{"".join(segments)}</div>'
            f'<div class="vt-legend">{"".join(legend)}</div></div>')


def heading(text: str) -> None:
    st.html(f'<div class="vt-h">{escape(text)}</div>')


def footer(text: str) -> None:
    st.html(f'<div class="vt-foot">{text}</div>')


# --- tableaux ---------------------------------------------------------------------

def _priority_column() -> st.column_config.Column:
    """La priorité s'affiche en pastille colorée (rampe ordinale validée)."""
    return st.column_config.MultiselectColumn(
        t("col.priority"), options=PRIORITY_LABELS, color=PRIORITY_HEX, disabled=True,
        width="small")


def column_config(columns: list[str], extra: dict | None = None) -> dict:
    cc = st.column_config
    special = {
        "priority": _priority_column(),
        "max_priority": _priority_column(),
        "epss": cc.NumberColumn(t("col.epss"), format="%.3f", width=70),
        "max_epss": cc.NumberColumn(t("col.epss"), format="%.3f", width=70),
        "cvss": cc.NumberColumn(t("col.cvss"), format="%.1f", width=60),
        "in_kev": cc.CheckboxColumn(t("col.in_kev"), width=55),
        "due_date": cc.DateColumn(t("col.due_date"), format="DD/MM/YYYY", width=95),
        "scan_date": cc.DatetimeColumn(t("col.scan_date"), format="DD/MM/YYYY", width=100),
        "reason": cc.TextColumn(t("col.reason"), width=290),
        "title": cc.TextColumn(t("col.title"), width=290),
        "asset": cc.TextColumn(t("col.host"), width=120),
        "host": cc.TextColumn(t("col.ip"), width=120),
        "cve": cc.TextColumn(t("col.cve"), width=130),
        "key": cc.TextColumn(t("col.key"), width=200),
        "role": cc.TextColumn(t("col.role"), width=170),
        "criticality": cc.NumberColumn(t("col.criticality"), width=75),
        "n_cves": cc.NumberColumn(t("col.n_cves"), width=70),
        "n_kev": cc.NumberColumn(t("col.n_kev"), width=70),
        "rank": cc.NumberColumn("#", width=40),
        "status": cc.TextColumn(t("col.status"), width=150),
    }
    config = {c: special.get(c, t(f"col.{c}")) for c in columns}
    config.update(extra or {})
    return config


def prepare(df: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    view = df[[c for c in columns if c in df.columns]].copy()
    for col in ("priority", "max_priority"):
        if col in view.columns:  # une liste d'une valeur = une pastille
            view[col] = view[col].map(lambda v: [v])
    if "scan_date" in view.columns:  # Streamlit attend des dates sans fuseau
        view["scan_date"] = pd.to_datetime(view["scan_date"], utc=True).dt.tz_convert(None)
    return view


def table(df: pd.DataFrame, columns: list[str], key: str, height: int | str = "auto",
          selectable: bool = False, extra: dict | None = None):
    """Tableau ; si ``selectable``, renvoie l'index (positionnel) de la ligne cliquée.

    La sélection se fait par cellule : la colonne de cases à cocher d'une sélection
    par ligne change de largeur au-delà de 100 lignes et décalerait le tableau.
    """
    view = prepare(df, columns)
    if isinstance(height, int):  # pas de lignes vides sous un tableau court
        height = min(height, 38 + 35 * max(len(view), 1) + 2)
    kwargs = {"on_select": "rerun", "selection_mode": "single-cell"} if selectable else {}
    event = st.dataframe(view, column_config=column_config(list(view.columns), extra),
                         hide_index=True, width="stretch", height=height, key=key, **kwargs)
    if selectable and event.selection.cells:
        return event.selection.cells[0][0]
    return None


def csv_download(df: pd.DataFrame, columns: list[str], file_name: str, key: str) -> None:
    st.download_button(t("ui.common.download_csv"), to_csv_bytes(df, columns),
                       file_name=file_name, mime="text/csv", key=key, icon=":material/download:")


def multiselect(container, label: str, options, **kwargs):
    """``multiselect`` avec un texte d'invite en français."""
    return container.multiselect(label, options, placeholder=t("ui.common.choose"), **kwargs)


def chips(values: list[str]) -> str:
    return "".join(f'<span class="vt-chip">{escape(v)}</span>' for v in values)
