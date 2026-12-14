"""État de session et calculs mis en cache pour l'interface."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import date

import pandas as pd
import streamlit as st

from priora.enrich import EnrichmentData, load_enrichment
from priora.models import ImportResult
from priora.pipeline import Analysis, analyze, load_samples
from priora.scoring.inventory import Inventory, load_inventory
from priora.scoring.policy import Policy, load_policy
from priora.texts import t


@dataclass
class UploadedScan:
    """Fichier déposé, conservé en session indépendamment de la zone de dépôt.

    Streamlit vide l'état d'un widget dès qu'il n'est plus affiché : garder les
    fichiers ici évite de les perdre en passant d'un écran à l'autre.
    """

    name: str
    key: str
    data: bytes
    frame: pd.DataFrame | None = None
    read_warnings: list[str] = field(default_factory=list)
    read_error: str | None = None
    result: ImportResult | None = None
    cache_key: tuple | None = None


@dataclass
class Session:
    uploads: dict[str, UploadedScan] = field(default_factory=dict)
    samples: list[ImportResult] = field(default_factory=list)
    sample_inventory: Inventory | None = None
    inventory: Inventory | None = None
    policy: Policy = field(default_factory=load_policy)
    use_today: bool = True
    keep_log: bool = False
    feeds_version: int = 0


def session() -> Session:
    if "vt" not in st.session_state:
        st.session_state["vt"] = Session()
    return st.session_state["vt"]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


@st.cache_resource(show_spinner="Chargement des flux KEV et EPSS…")
def enrichment(version: int, force: bool = False) -> EnrichmentData:
    """Mise en cache par numéro de version : incrémenté après une mise à jour."""
    return load_enrichment(force_download=force)


def current_enrichment() -> EnrichmentData:
    return enrichment(session().feeds_version)


def load_sample_data() -> None:
    s = session()
    s.samples, s.sample_inventory = load_samples()


def _bump(counter: str) -> None:
    st.session_state[counter] = st.session_state.get(counter, 0) + 1


def is_demo() -> bool:
    """Le jeu d'exemple fictif est chargé (il n'est jamais mêlé à de vrais fichiers)."""
    return bool(session().samples)


def notify(message: str) -> None:
    """Message à afficher au prochain rendu (les callbacks ne peuvent pas afficher)."""
    st.session_state["vt_notice"] = message


def add_uploads(widget_key: str) -> None:
    """Callback de la zone de dépôt : garde les fichiers en session puis la vide.

    Un vrai fichier remplace l'exemple fictif : les deux ne sont jamais mélangés.
    """
    s = session()
    files = st.session_state.get(widget_key) or []
    if files and s.samples:
        remove_samples()
        notify(t("ui.import.samples_replaced"))
    for uploaded in files:
        data = uploaded.getvalue()
        key = f"{uploaded.name}:{digest(data)}"
        s.uploads.setdefault(key, UploadedScan(uploaded.name, key, data))
    _bump("uploader_key")


def remove_upload(key: str) -> None:
    session().uploads.pop(key, None)


def add_inventory(widget_key: str) -> None:
    uploaded = st.session_state.get(widget_key)
    if uploaded is not None:
        data = uploaded.getvalue()
        session().inventory = load_inventory(data, f"{uploaded.name}:{digest(data)}")
    _bump("inventory_key")


def remove_inventory() -> None:
    session().inventory = None


def clear_all() -> None:
    old = session()
    st.session_state["vt"] = Session(policy=old.policy, use_today=old.use_today,
                                     keep_log=old.keep_log, feeds_version=old.feeds_version)
    st.session_state.pop(KEPT, None)
    for key in [k for k in st.session_state if str(k).startswith("mapping-yaml:")]:
        del st.session_state[key]
    _bump("uploader_key")


def remove_samples() -> None:
    s = session()
    s.samples, s.sample_inventory = [], None


# --- valeurs des widgets conservées d'un écran à l'autre ----------------------
#: préfixes des clés de widgets (filtres, choix de format, comparaison, rapport)
KEPT_PREFIXES = ("f-", "cmp-", "results-view", "adapter:", "mapping:", "scan-date:", "rep-")
#: widgets dont les options dépendent des données : oubliés si les données changent
DATA_BOUND = ("f-hosts", "f-scanners", "cmp-base", "cmp-cur")
KEPT = "vt_kept"


def data_signature() -> str:
    return ",".join(sorted(f"{r.source_name}:{len(r.detections)}" for r in import_results()))


def _keep_widgets() -> None:
    """Mémorise puis réinjecte les valeurs des widgets lors d'un changement d'écran.

    Streamlit efface l'état d'un widget non affiché ; écrire sa valeur depuis un
    callback est la façon prévue de la rétablir.
    """
    kept = st.session_state.setdefault(KEPT, {"data": data_signature(), "values": {}})
    values = kept["values"]
    for key in list(st.session_state):
        if isinstance(key, str) and key.startswith(KEPT_PREFIXES):
            values[key] = st.session_state[key]
    if kept["data"] != data_signature():
        kept["data"] = data_signature()
        for key in DATA_BOUND:
            values.pop(key, None)
            st.session_state.pop(key, None)
    for key, value in values.items():
        st.session_state[key] = value


def on_navigate() -> None:
    """Callback de la barre de navigation (la clé ``screen`` est déjà à jour)."""
    _keep_widgets()


def go(screen: str) -> None:
    """Change d'écran (à utiliser comme callback de bouton)."""
    _keep_widgets()
    st.session_state["screen"] = screen


def import_results() -> list[ImportResult]:
    s = session()
    return [u.result for u in s.uploads.values() if u.result and u.result.ok] + list(s.samples)


def active_inventory() -> Inventory | None:
    s = session()
    return s.sample_inventory if s.samples else s.inventory


def reference_date() -> date | None:
    s = session()
    return None if s.use_today else s.policy.reference_date


def analysis_signature() -> str:
    """Empreinte des entrées de l'analyse (données, inventaire, politique, flux, date)."""
    results = import_results()
    s = session()
    inventory = active_inventory()
    return "|".join([
        ",".join(sorted(f"{r.source_name}:{len(r.detections)}:{id(r)}" for r in results)),
        str(id(inventory)), s.policy.model_dump_json(), str(reference_date()),
        str(s.use_today), str(s.feeds_version), date.today().isoformat(),
    ])


def analysis() -> Analysis | None:
    """Analyse recalculée seulement si les données ou la politique changent."""
    results = import_results()
    if not any(r.detections for r in results):
        return None
    s = session()
    inventory = active_inventory()
    signature = analysis_signature()
    cached = st.session_state.get("vt_analysis")
    if cached and cached[0] == signature:
        return cached[1]
    result = analyze(results, s.policy, current_enrichment(), inventory, reference_date())
    st.session_state["vt_analysis"] = (signature, result)
    return result
