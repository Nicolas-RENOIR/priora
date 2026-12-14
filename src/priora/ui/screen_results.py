"""Écran ② Résultats : liste priorisée, hôtes, évolution entre deux scans."""

from __future__ import annotations

from datetime import timedelta
from html import escape

import pandas as pd
import streamlit as st

from priora.models import Priority
from priora.report.csv_export import FINDINGS_EXPORT
from priora.report.html import PRIORITY_COLORS
from priora.scoring.compare import (
    STATUSES,
    compare_scans,
    default_pair,
    scan_catalog,
    summarize,
)
from priora.texts import t
from priora.ui import state
from priora.ui.components import (
    PRIORITY_LABELS,
    chips,
    csv_download,
    distribution_bar,
    kpi_cards,
    multiselect,
    page_title,
    table,
)

DETECTION_VIEW = ["priority", "due_date", "asset", "title", "reason", "n_cves", "max_epss",
                  "cvss"]
FINDING_VIEW = ["priority", "due_date", "asset", "cve", "title", "reason", "in_kev", "epss",
                "cvss"]
DETECTION_EXPORT = ["priority", "due_date", "host", "hostname", "role", "criticality", "title",
                    "reason", "n_cves", "n_kev", "max_epss", "cvss", "severity", "cves",
                    "scanners", "ports", "finding_id", "scan_date", "solution"]
HOST_VIEW = ["rank", "asset", "host", "role", "criticality", "score", "max_priority", "urgent",
             "high", "medium", "low", "n_kev"]
HOST_EXPORT = ["rank", "host", "hostname", "role", "criticality", "score", "max_priority",
               "urgent", "high", "medium", "low", "n_kev", "in_inventory", "n_cves", "last_scan",
               "scanners"]
HOST_DETECTIONS = ["priority", "due_date", "title", "reason", "n_cves", "max_epss", "cvss"]
CHANGES_VIEW = ["status", "asset", "host", "key", "title", "cvss"]
CHANGES_EXPORT = ["status", "host", "hostname", "key", "cve", "title", "cvss"]


def asset_name(hostname: str, host: str) -> str:
    """Nom court de l'hôte (sans domaine), à défaut son adresse IP."""
    return hostname.split(".")[0] if hostname else host


def with_asset(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["asset"] = [asset_name(name or "", ip)
                   for name, ip in zip(df["hostname"], df["host"], strict=True)]
    return df


def _fmt_date(value) -> str:
    return value.strftime("%d/%m/%Y") if value is not None and not pd.isna(value) else "–"


# --- en-tête : chiffres clés et répartition ------------------------------------------

def _overview(analysis) -> None:
    counts = analysis.priority_counts
    findings = analysis.findings
    kev = findings.loc[findings["in_kev"].astype(bool), "cve"].nunique()
    urgent_due = analysis.reference_date + timedelta(days=analysis.policy.deadline(Priority.URGENT))
    critical_hosts = int((analysis.hosts["criticality"] >= 3).sum())
    kpi_cards([
        (len(analysis.detections), t("ui.results.kpi_detections"),
         t("ui.results.kpi_detections_sub", n=len(findings))),
        (counts["urgent"], t("ui.results.kpi_urgent"),
         t("ui.results.kpi_urgent_sub", date=_fmt_date(urgent_due)),
         PRIORITY_COLORS[Priority.URGENT]),
        (int(kev), t("ui.results.kpi_kev"), t("ui.results.kpi_kev_sub"),
         PRIORITY_COLORS[Priority.HIGH]),
        (len(analysis.hosts), t("ui.results.kpi_hosts"),
         t("ui.results.kpi_hosts_sub", n=critical_hosts)),
    ])
    distribution_bar(counts)


# --- vue Vulnérabilités --------------------------------------------------------------

def _filters(df: pd.DataFrame):
    container = st.container(key="vt-filters")
    c1, c2, c3, c4 = container.columns([3.2, 1.3, 3, 1.4], vertical_alignment="center")
    priorities = c1.pills(t("col.priority"), PRIORITY_LABELS, selection_mode="multi",
                          label_visibility="collapsed", key="f-priority")
    kev_only = c2.toggle(t("ui.common.priority_kev"), key="f-kev")
    search = c3.text_input(t("ui.results.search"), key="f-search",
                           placeholder=t("ui.results.search_placeholder"),
                           label_visibility="collapsed", icon=":material/search:")
    with c4.popover(t("ui.results.more_filters"), icon=":material/tune:", width="stretch"):
        per_cve = st.toggle(t("ui.results.per_cve"), key="f-per-cve")
        names = dict(zip(df["host"], df["asset"], strict=False))
        hosts = multiselect(st, t("ui.results.f_host"), sorted(names, key=names.get),
                            format_func=lambda h: f"{names[h]} ({h})" if names[h] != h else h,
                            key="f-hosts")
        scanners_all = sorted({s for v in df["scanners"] for s in v.split(", ") if s})
        scanners = multiselect(st, t("ui.results.f_scanner"), scanners_all, key="f-scanners")
        cve_filter = st.radio(t("ui.results.f_cve"), ["all", "with", "without"], horizontal=True,
                              format_func=lambda v: t(f"ui.results.f_cve_{v}"), key="f-cve")
    return priorities, kev_only, search, per_cve, hosts, scanners, cve_filter


def _apply(df, view, priorities, kev_only, search, hosts, scanners, cve_filter) -> pd.DataFrame:
    mask = pd.Series(True, index=df.index)
    if priorities:
        mask &= df["priority"].isin(priorities)
    if kev_only:
        mask &= (df["in_kev"] if view == "findings" else df["n_kev"] > 0).astype(bool)
    if hosts:
        mask &= df["host"].isin(hosts)
    if scanners:
        wanted = set(scanners)
        mask &= df["scanners"].map(lambda v: bool(set(v.split(", ")) & wanted))
    if cve_filter != "all":
        mask &= df["has_cve"].astype(bool) == (cve_filter == "with")
    if search and search.strip():
        needle = search.strip().lower()
        cols = ["title", "reason", "host", "hostname", "cve" if view == "findings" else "cves"]
        mask &= df[cols].astype(str).apply(
            lambda c: c.str.lower().str.contains(needle, regex=False)).any(axis=1)
    return df[mask]


def _detail(row: pd.Series, view: str) -> None:
    with st.container(border=True):
        heading = row["cve"] if view == "findings" and row["cve"] else row["title"]
        st.markdown(f"**{row['priority']}** · {heading}")
        if view == "findings" and row["cve"]:
            st.caption(row["title"])
        st.html(f'<div class="vt-reason"><b>{escape(t("ui.results.detail_reason"))}</b><br>'
                f'{escape(row["reason"])}</div>')
        st.caption(t("ui.results.detail_meta", host=f"{row['host']} {row['hostname']}".strip(),
                     ports=row["ports"] or "–", crit=row["criticality"],
                     scanners=row["scanners"]) + " · "
                   + t("ui.results.detail_due", date=_fmt_date(row["due_date"])))
        cves = [c for c in (row.get("cves") or "").split(", ") if c] if view == "detections" else []
        if cves:
            st.markdown(f"**{t('ui.results.detail_cves', n=len(cves))}**")
            st.html(f"<div>{chips(cves[:120])}</div>")
        if row.get("solution"):
            st.markdown(f"**{t('ui.results.detail_solution')}**")
            st.text(row["solution"])


def _vulns(analysis) -> None:
    detections = with_asset(analysis.detections)
    priorities, kev_only, search, per_cve, hosts, scanners, cve_filter = _filters(detections)
    view = "findings" if per_cve else "detections"
    df = with_asset(analysis.findings) if per_cve else detections
    filtered = _apply(df, view, priorities, kev_only, search, hosts, scanners,
                      cve_filter).reset_index(drop=True)
    st.caption(t("ui.common.rows", n=len(filtered), total=len(df)) + " · "
               + t("ui.results.select_hint"))
    selected = table(filtered, FINDING_VIEW if per_cve else DETECTION_VIEW, key=f"vulns-{view}",
                     height=480, selectable=True)
    if selected is not None and selected < len(filtered):
        _detail(filtered.iloc[selected], view)
    c1, c2 = st.columns([1, 4], vertical_alignment="center")
    with c1:
        csv_download(filtered, FINDINGS_EXPORT if per_cve else DETECTION_EXPORT,
                     t("ui.results.file_vulns"), key=f"dl-{view}")
    notes = [t("ui.results.no_cve_note")]
    if analysis.out_of_scope:
        notes.append(t("ui.results.out_of_scope", n=analysis.out_of_scope))
    c2.caption(" ".join(notes))


# --- vue Hôtes ------------------------------------------------------------------------

def _hosts(analysis) -> None:
    hosts = with_asset(analysis.hosts).reset_index(drop=True)
    st.caption(t("ui.results.host_score_help") + " " + t("ui.results.host_select_hint"))
    max_score = float(hosts["score"].max() or 1)
    selected = table(hosts, HOST_VIEW, key="hosts", height=420, selectable=True, extra={
        "score": st.column_config.ProgressColumn(t("col.score"), format="%.0f", min_value=0,
                                                 max_value=max_score, width=150)})
    csv_download(hosts, HOST_EXPORT, t("ui.results.file_hosts"), key="dl-hosts")
    if selected is None or selected >= len(hosts):
        return
    row = hosts.iloc[selected]
    with st.container(border=True):
        name = f"{row['host']} {row['hostname'] or ''}".strip()
        title = t("ui.results.host_detail", host=name, n=row["n_detections"], score=row["score"])
        st.markdown(f"**{title}**")
        if row["role"]:
            st.caption(row["role"])
        if not row["in_inventory"]:
            st.caption(t("ui.results.not_in_inventory",
                         default=analysis.policy.criticality.default))
        dets = analysis.detections[analysis.detections["host"] == row["host"]]
        table(dets, HOST_DETECTIONS, key="host-detail")


# --- vue Évolution ----------------------------------------------------------------------

def _changes(analysis) -> None:
    st.caption(t("ui.results.changes_intro"))
    catalog = scan_catalog(analysis.all_detections)
    pair = default_pair(catalog)
    if pair is None:
        st.info(t("ui.results.changes_need_two"), icon=":material/info:")
        return
    ids = list(catalog["scan_id"])
    names = {r.scan_id: f"{r.scan_name or r.scan_id} — {r.scan_date:%d/%m/%Y} ({r.scanner})"
             for r in catalog.itertuples()}
    c1, c2 = st.columns(2)
    baseline = c1.selectbox(t("ui.results.baseline"), ids, index=ids.index(pair[0][0]),
                            format_func=names.get, key="cmp-base")
    current = c2.selectbox(t("ui.results.current"), ids, index=ids.index(pair[1][0]),
                           format_func=names.get, key="cmp-cur")
    comparison = compare_scans(analysis.all_detections, [baseline], [current])
    summary = summarize(comparison)
    accents = {"new": PRIORITY_COLORS[Priority.URGENT], "fixed": "#2e7d32"}
    kpi_cards([(summary[s], t(f"compare.status.{s}"), "", *([accents[s]] if s in accents else []))
               for s in STATUSES])
    labels = {s: t(f"compare.status.{s}") for s in STATUSES}
    statuses = st.pills(t("ui.results.status_filter"), list(STATUSES), selection_mode="multi",
                        default=["new", "fixed"], format_func=labels.get, key="cmp-status")
    detail = with_asset(comparison[comparison["status"].isin(statuses or STATUSES)])
    detail["status"] = detail["status"].map(labels)
    table(detail, CHANGES_VIEW, key="cmp-detail", height=420)
    csv_download(detail, CHANGES_EXPORT, t("ui.results.file_changes"), key="dl-cmp")


def render() -> None:
    analysis = state.analysis()
    if analysis is None:
        page_title(t("ui.nav.results"))
        st.info(t("ui.common.no_data"), icon=":material/upload_file:")
        st.button(t("ui.common.go_import"), on_click=state.go, args=("import",))
        return
    files = len(state.import_results())
    page_title(t("ui.nav.results"), t("ui.results.subtitle", n=files,
                                       date=_fmt_date(analysis.reference_date)))
    _overview(analysis)
    views = ["vulns", "hosts", "changes"]
    view = st.segmented_control("vue", views, default="vulns", required=True,
                                format_func=lambda v: t(f"ui.results.views.{v}"),
                                label_visibility="collapsed", key="results-view")
    {"vulns": _vulns, "hosts": _hosts, "changes": _changes}[view or "vulns"](analysis)
