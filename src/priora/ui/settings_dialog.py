"""Fenêtre ⚙ Paramètres : règle de priorité, délais, score, données."""

from __future__ import annotations

from datetime import date

import streamlit as st

from priora.config import load_sources
from priora.models import Priority
from priora.scoring.policy import Policy, save_policy
from priora.texts import t
from priora.ui import state
from priora.ui.components import multiselect

SEVERITIES = ["critical", "high", "medium", "low"]
ORDERED = sorted(Priority, reverse=True)


def _rule_tab(policy: Policy, data: dict) -> None:
    data["rules"]["urgent"]["in_kev"] = st.toggle(
        t("ui.settings.kev_rule"), policy.rules.urgent.in_kev, key=_key("kev"))
    for level in ("high", "medium"):
        rule = getattr(policy.rules, level)
        st.markdown(t(f"ui.settings.{level}_rule"))
        c1, c2 = st.columns(2)
        data["rules"][level]["cvss_min"] = c1.number_input(
            t("ui.settings.cvss_min"), 0.0, 10.0, float(rule.cvss_min), 0.1,
            key=_key(f"{level}-cvss"))
        data["rules"][level]["epss_min"] = c2.number_input(
            t("ui.settings.epss_min"), 0.0, 1.0, float(rule.epss_min), 0.01, format="%.3f",
            key=_key(f"{level}-epss"))
        data["rules"][level]["no_cve_severities"] = multiselect(
            st, t("ui.settings.no_cve_sev"), SEVERITIES, default=rule.no_cve_severities,
            format_func=str.capitalize, key=_key(f"{level}-sev"))
    c1, c2 = st.columns(2)
    data["criticality"]["default"] = c1.selectbox(
        t("ui.settings.crit_default"), [1, 2, 3], index=policy.criticality.default - 1,
        key=_key("crit-default"))
    data["criticality"]["bump_at"] = c2.selectbox(
        t("ui.settings.crit_bump_at"), [1, 2, 3, 4], index=policy.criticality.bump_at - 1,
        format_func=lambda v: t("ui.settings.never") if v == 4 else str(v),
        key=_key("crit-bump"))


def _deadlines_tab(policy: Policy, data: dict) -> bool:
    s = state.session()
    use_today = st.toggle(t("ui.settings.reference_today"), s.use_today, key=_key("today"))
    ref = st.date_input(t("ui.settings.reference_date"), policy.reference_date or date.today(),
                        format="DD/MM/YYYY", disabled=use_today, key=_key("ref"))
    data["reference_date"] = None if use_today else ref
    st.markdown(f"**{t('ui.settings.deadlines')}**")
    for col, p in zip(st.columns(4), ORDERED, strict=True):
        data["deadlines_days"][p.key] = col.number_input(
            p.label, 1, 3650, int(policy.deadline(p)), key=_key(f"deadline-{p.key}"))
    st.markdown(f"**{t('ui.settings.weights')}**")
    for col, p in zip(st.columns(4), ORDERED, strict=True):
        data["host_score_weights"][p.key] = col.number_input(
            p.label, 0.0, 1000.0, float(policy.host_score_weights.of(p)), 1.0,
            key=_key(f"weight-{p.key}"))
    data["scope"]["latest_scan_only"] = st.toggle(
        t("ui.settings.scope_latest"), policy.scope.latest_scan_only, key=_key("scope"))
    return use_today


def _data_tab() -> bool:
    s = state.session()
    keep_log = st.toggle(t("ui.settings.keep_log"), s.keep_log, key=_key("keep-log"))
    st.divider()
    sources = load_sources()
    st.caption(t("ui.settings.feeds_help", cache=sources.cache_dir, ttl=sources.cache.ttl_hours))
    if sources.offline:
        st.info(t("ui.settings.offline_on"), icon=":material/cloud_off:")
    for status in state.current_enrichment().statuses.values():
        st.markdown("• " + status.describe())
        if status.error:
            st.caption(status.error)
    if st.button(t("ui.settings.update"), disabled=sources.offline, key=_key("update"),
                 icon=":material/refresh:"):
        s.feeds_version += 1
        fresh = state.enrichment(s.feeds_version, force=True)
        errors = [x.error for x in fresh.statuses.values() if x.error]
        if errors:
            st.error(t("ui.settings.update_failed", error=" ; ".join(errors)))
        else:
            st.success(t("ui.settings.updated"))
    st.caption(f"{sources.kev.url}  \n{sources.epss.url}")
    st.caption(t("feeds.epss_citation"))
    return keep_log


def _key(name: str) -> str:
    """Clé d'un champ de la fenêtre, propre à chaque ouverture."""
    return f"s-{st.session_state.get('settings_opened', 0)}-{name}"


def open_settings() -> None:
    """Ouvre la fenêtre sur les réglages en vigueur.

    Les réglages ne s'appliquent qu'avec « Enregistrer ». Fermer avec la croix ne
    relance pas la page et le navigateur garderait la saisie abandonnée : les champs
    reçoivent donc de nouvelles clés à chaque ouverture (les anciennes sont oubliées).
    """
    for key in [k for k in st.session_state if str(k).startswith("s-")]:
        del st.session_state[key]
    st.session_state["settings_opened"] = st.session_state.get("settings_opened", 0) + 1
    _settings()


@st.dialog(t("ui.settings.title"), width="large")
def _settings() -> None:
    s = state.session()
    policy = s.policy
    data = policy.model_dump()
    tab_rule, tab_deadlines, tab_data = st.tabs(
        [t("ui.settings.tab_rule"), t("ui.settings.tab_deadlines"), t("ui.settings.tab_data")])
    with tab_rule:
        _rule_tab(policy, data)
    with tab_deadlines:
        use_today = _deadlines_tab(policy, data)
    with tab_data:
        keep_log = _data_tab()

    st.write("")
    actions = st.container(horizontal=True, horizontal_alignment="right")
    if actions.button(t("ui.settings.save"), help=t("ui.settings.save_help"), type="primary",
                      icon=":material/check:", key=_key("save")):
        s.policy = Policy.model_validate(data)
        s.use_today = use_today
        s.keep_log = keep_log
        try:
            save_policy(s.policy)
        except OSError as exc:  # réglages appliqués à la session, mais pas au fichier
            st.error(t("ui.settings.save_failed", error=exc))
            return
        st.rerun()
