"""Chaîne complète : détections -> périmètre -> enrichissement -> priorités -> hôtes.

Trois vues sont produites (DataFrames) :

* ``findings`` : une ligne par couple (hôte, CVE) — ou (hôte, OID) sans CVE —,
  fusionnée entre fichiers et scanners (colonne ``scanners``). C'est le tableau
  de priorisation, avec sa colonne ``reason`` ;
* ``detections`` : une ligne par détection (fusion des doublons inter-scanners
  portant exactement les mêmes CVE sur le même hôte). Sa priorité est la plus
  haute de ses CVE ;
* ``hosts`` : classement des hôtes. Le score somme les DÉTECTIONS (une
  détection à 90 CVE compte une fois), pas les CVE éclatées.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pandas as pd

from priora.adapters import import_file
from priora.enrich import EnrichmentData, FeedStatus
from priora.models import Detection, ImportResult, Priority
from priora.paths import samples_dir
from priora.scoring.compare import finding_key
from priora.scoring.engine import classify
from priora.scoring.inventory import Inventory, load_inventory
from priora.scoring.policy import Policy
from priora.texts import t

FINDING_COLUMNS = [
    "priority", "priority_level", "base_level", "host", "hostname", "role", "criticality",
    "cve", "key", "title", "reason", "in_kev", "kev_date_added", "kev_ransomware", "epss",
    "epss_percentile", "cvss", "severity", "has_cve", "scanners", "ports", "n_detections",
    "due_date", "scan_date", "solution",
]
DETECTION_COLUMNS = [
    "priority", "priority_level", "base_level", "host", "hostname", "role", "criticality",
    "title", "reason", "n_cves", "n_kev", "max_epss", "cvss", "severity", "has_cve", "cves",
    "scanners", "ports", "finding_id", "fingerprint", "uids", "due_date", "scan_date", "solution",
]
HOST_COLUMNS = [
    "rank", "host", "hostname", "role", "criticality", "in_inventory", "score", "max_priority",
    "max_level", "n_detections", "urgent", "high", "medium", "low", "n_cves", "n_kev",
    "last_scan", "scanners",
]


@dataclass
class Analysis:
    findings: pd.DataFrame
    detections: pd.DataFrame
    hosts: pd.DataFrame
    in_scope: list[Detection]
    all_detections: list[Detection]
    policy: Policy
    reference_date: date
    feed_statuses: dict[str, FeedStatus] = field(default_factory=dict)
    out_of_scope: int = 0
    inventory: Inventory | None = None

    @property
    def priority_counts(self) -> dict[str, int]:
        """Nombre de DÉTECTIONS par priorité (clé technique)."""
        counts = self.detections["priority_level"].value_counts().to_dict()
        return {p.key: int(counts.get(int(p), 0)) for p in sorted(Priority, reverse=True)}


# --- import et périmètre ---------------------------------------------------------

def collect(results: Iterable[ImportResult | Detection]) -> list[Detection]:
    """Aplatit les imports et retire les détections importées deux fois (même uid)."""
    seen: dict[str, Detection] = {}
    for item in results:
        dets = [item] if isinstance(item, Detection) else item.detections
        for det in dets:
            seen.setdefault(det.uid, det)
    return list(seen.values())


def select_scope(detections: list[Detection], latest_scan_only: bool) -> list[Detection]:
    """Garde, pour chaque (hôte, scanner), le scan le plus récent.

    La date d'un scan est la plus récente des dates de ses détections.
    """
    if not latest_scan_only:
        return list(detections)
    scan_date: dict[str, datetime] = {}
    for det in detections:
        scan_date[det.scan_id] = max(scan_date.get(det.scan_id, det.scan_date), det.scan_date)
    latest: dict[tuple[str, str], tuple[datetime, str]] = {}
    for det in detections:
        key = (det.host, det.scanner)
        candidate = (scan_date[det.scan_id], det.scan_id)
        if key not in latest or candidate > latest[key]:
            latest[key] = candidate
    return [d for d in detections if latest[(d.host, d.scanner)][1] == d.scan_id]


def detection_fingerprint(det: Detection) -> str:
    """Deux détections de même empreinte sur un même hôte sont fusionnées."""
    if det.cves:
        return "cves:" + ",".join(sorted(det.cves))
    return finding_key(det, None)


def _port(det: Detection) -> str:
    if det.port is None:
        return ""
    return f"{det.port}/{det.protocol}" if det.protocol else str(det.port)


def _join(values: Iterable) -> str:
    return ", ".join(sorted({str(v) for v in values if v not in (None, "")}))


# --- analyse -----------------------------------------------------------------------

def analyze(
    detections: list[Detection] | Iterable[ImportResult],
    policy: Policy,
    enrichment: EnrichmentData,
    inventory: Inventory | None = None,
    reference_date: date | None = None,
) -> Analysis:
    all_dets = collect(detections)
    scope = select_scope(all_dets, policy.scope.latest_scan_only)
    ref = reference_date or policy.reference_date or datetime.now(UTC).date()
    inventory = inventory or Inventory()
    default_crit = policy.criticality.default

    def due(level: int) -> date:
        return ref + timedelta(days=policy.deadline(Priority(level)))

    finding_rows: list[dict] = []
    detection_rows: list[dict] = []
    for det in scope:
        crit = inventory.criticality(det.host, default_crit)
        role = inventory.role(det.host)
        findings = enrichment.enrich_all(det.to_findings())
        decided = [(f, classify(f, policy, crit)) for f in findings]
        for f, d in decided:
            finding_rows.append({
                "priority_level": int(d.priority), "base_level": int(d.base_priority),
                "host": det.host, "hostname": det.hostname, "role": role, "criticality": crit,
                "cve": f.cve or "", "key": finding_key(det, f.cve), "title": det.title,
                "reason": d.reason, "in_kev": f.in_kev, "kev_date_added": f.kev_date_added,
                "kev_ransomware": f.kev_ransomware, "epss": f.epss,
                "epss_percentile": f.epss_percentile, "cvss": f.cvss_score,
                "severity": det.scanner_severity, "has_cve": f.cve is not None,
                "scanner": det.scanner, "port": _port(det), "uid": det.uid,
                "scan_date": det.scan_date, "solution": det.solution,
            })
        top_f, top_d = max(decided, key=lambda fd: (
            fd[1].priority, fd[1].base_priority, fd[0].in_kev,
            fd[0].epss if fd[0].epss is not None else -1,
            fd[0].cvss_score if fd[0].cvss_score is not None else -1))
        reason = top_d.reason
        if len(det.cves) > 1:
            reason = t("reason.cve_prefix", cve=top_f.cve, reason=reason) + t(
                "reason.n_cves", n=len(det.cves))
        epss_values = [f.epss for f in findings if f.epss is not None]
        detection_rows.append({
            "priority_level": int(top_d.priority), "base_level": int(top_d.base_priority),
            "host": det.host, "hostname": det.hostname, "role": role, "criticality": crit,
            "title": det.title, "reason": reason, "n_cves": len(det.cves),
            "n_kev": sum(f.in_kev for f in findings),
            "max_epss": max(epss_values) if epss_values else None, "cvss": det.cvss_score,
            "severity": det.scanner_severity, "has_cve": bool(det.cves),
            "cves": ", ".join(det.cves), "scanner": det.scanner, "port": _port(det),
            "finding_id": det.scanner_finding_id, "fingerprint": detection_fingerprint(det),
            "uid": det.uid, "scan_date": det.scan_date, "solution": det.solution,
        })

    findings_df = _merge_findings(pd.DataFrame(finding_rows), due)
    detections_df = _merge_detections(pd.DataFrame(detection_rows), due)
    hosts_df = _hosts(detections_df, findings_df, policy, inventory)
    return Analysis(
        findings=findings_df, detections=detections_df, hosts=hosts_df, in_scope=scope,
        all_detections=all_dets, policy=policy, reference_date=ref,
        feed_statuses=enrichment.statuses, out_of_scope=len(all_dets) - len(scope),
        inventory=inventory,
    )


def _sort_for_top(df: pd.DataFrame, extra: list[str]) -> pd.DataFrame:
    return df.sort_values(["priority_level", "base_level", *extra],
                          ascending=[False] * (2 + len(extra)), na_position="last")


def _label(level: int) -> str:
    return Priority(int(level)).label


def _first_nonempty(series: pd.Series) -> str:
    return next((v for v in series if v), "")


def _group_merge(rows: pd.DataFrame, keys: list[str], agg: dict[str, tuple],
                 joined: dict[str, str], counted: dict[str, str]) -> pd.DataFrame:
    """Groupe ``rows`` par ``keys`` ; seules les clés en double passent par l'agrégation.

    La plupart des groupes ne contiennent qu'une ligne : on les recopie tels quels
    (les agrégations Python, coûteuses, ne portent que sur les vrais doublons).
    ``joined`` : colonne de sortie -> colonne source, valeurs distinctes jointes ;
    ``counted`` : colonne de sortie -> colonne source, nombre de valeurs distinctes.
    """
    size = rows.groupby(keys, sort=False)[keys[0]].transform("size")
    single = rows[size == 1].copy()
    for out, src in joined.items():
        single[out] = single[src].map(lambda v: "" if v in (None, "") else str(v))
    for out in counted:
        single[out] = 1
    parts = [single]
    multi = rows[size > 1]
    if len(multi):
        spec = dict(agg)
        spec.update({out: (src, _join) for out, src in joined.items()})
        spec.update({out: (src, "nunique") for out, src in counted.items()})
        parts.append(multi.groupby(keys, sort=False).agg(**spec).reset_index())
    return pd.concat(parts, ignore_index=True)


def _merge_findings(rows: pd.DataFrame, due) -> pd.DataFrame:
    """Fusion (hôte, CVE ou OID) entre fichiers et scanners."""
    if rows.empty:
        return pd.DataFrame(columns=FINDING_COLUMNS)
    rows = _sort_for_top(rows, ["in_kev", "epss", "cvss"])
    first = ["priority_level", "base_level", "role", "criticality", "cve", "title", "reason",
             "kev_date_added", "severity", "has_cve", "solution"]
    agg = {c: (c, "first") for c in first}
    agg |= {c: (c, "max") for c in ("in_kev", "kev_ransomware", "epss", "epss_percentile",
                                    "cvss", "scan_date")}
    agg["hostname"] = ("hostname", _first_nonempty)
    merged = _group_merge(rows, ["host", "key"], agg,
                          joined={"scanners": "scanner", "ports": "port"},
                          counted={"n_detections": "uid"})
    merged["priority"] = merged["priority_level"].map(_label)
    merged["due_date"] = merged["priority_level"].map(due)
    merged = _sort_for_top(merged, ["in_kev", "epss", "cvss"]).reset_index(drop=True)
    return merged[FINDING_COLUMNS]


def _merge_detections(rows: pd.DataFrame, due) -> pd.DataFrame:
    """Fusion des détections identiques (même hôte, mêmes CVE ou même OID)."""
    if rows.empty:
        return pd.DataFrame(columns=DETECTION_COLUMNS)
    rows = _sort_for_top(rows, ["n_kev", "max_epss", "cvss"])
    first = ["priority_level", "base_level", "role", "criticality", "title", "reason",
             "severity", "has_cve", "cves", "finding_id", "solution"]
    agg = {c: (c, "first") for c in first}
    agg |= {c: (c, "max") for c in ("n_cves", "n_kev", "max_epss", "cvss", "scan_date")}
    agg["hostname"] = ("hostname", _first_nonempty)
    merged = _group_merge(rows, ["host", "fingerprint"], agg,
                          joined={"scanners": "scanner", "ports": "port", "uids": "uid"},
                          counted={})
    merged["priority"] = merged["priority_level"].map(_label)
    merged["due_date"] = merged["priority_level"].map(due)
    merged = _sort_for_top(merged, ["n_kev", "max_epss", "cvss"]).reset_index(drop=True)
    return merged[DETECTION_COLUMNS]


def host_score(base_levels: Iterable[int], criticality: int, policy: Policy) -> float:
    """Somme pondérée des priorités intrinsèques des détections x criticité."""
    weights = policy.host_score_weights
    return float(sum(weights.of(Priority(int(lvl))) for lvl in base_levels) * criticality)


def _hosts(dets: pd.DataFrame, findings: pd.DataFrame, policy: Policy,
           inventory: Inventory) -> pd.DataFrame:
    if dets.empty:
        return pd.DataFrame(columns=HOST_COLUMNS)
    with_cve = findings[findings["has_cve"].astype(bool)]
    n_cves = with_cve.groupby("host")["cve"].nunique()
    n_kev = with_cve[with_cve["in_kev"].astype(bool)].groupby("host")["cve"].nunique()
    rows = []
    for host, group in dets.groupby("host", sort=False):
        crit = int(group["criticality"].iloc[0])
        levels = group["priority_level"]
        rows.append({
            "host": host,
            "hostname": next((h for h in group["hostname"] if h), ""),
            "role": group["role"].iloc[0], "criticality": crit,
            "in_inventory": inventory.get(host) is not None,
            "score": host_score(group["base_level"], crit, policy),
            "max_level": int(levels.max()), "n_detections": len(group),
            "urgent": int((levels == Priority.URGENT).sum()),
            "high": int((levels == Priority.HIGH).sum()),
            "medium": int((levels == Priority.MEDIUM).sum()),
            "low": int((levels == Priority.LOW).sum()),
            "n_cves": int(n_cves.get(host, 0)),
            "n_kev": int(n_kev.get(host, 0)),
            "last_scan": group["scan_date"].max(),
            "scanners": _join(s for v in group["scanners"] for s in v.split(", ")),
        })
    hosts = pd.DataFrame(rows).sort_values(["score", "max_level"], ascending=False)
    hosts["max_priority"] = hosts["max_level"].map(_label)
    hosts["rank"] = range(1, len(hosts) + 1)
    return hosts.reset_index(drop=True)[HOST_COLUMNS]


# --- données d'exemple ---------------------------------------------------------------

def sample_files() -> tuple[list[Path], Path | None]:
    folder = samples_dir()
    scans = sorted(folder.glob("openvas_*.csv")) + sorted(folder.glob("autre_scanner_*.csv"))
    inventory = folder / "inventaire_ardoise.csv"
    return scans, inventory if inventory.is_file() else None


def samples_archive() -> bytes:
    """Fichiers du jeu d'exemple (scans, inventaire, README) dans une archive ZIP."""
    scans, inventory = sample_files()
    files = [*scans, *([inventory] if inventory else []), samples_dir() / "README.md"]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            if path.is_file():
                archive.write(path, f"priora-exemple/{path.name}")
    return buffer.getvalue()


def load_samples() -> tuple[list[ImportResult], Inventory | None]:
    """Charge le jeu d'exemple fictif (scans + inventaire)."""
    scans, inventory_path = sample_files()
    results = [import_file(p) for p in scans]
    inventory = load_inventory(inventory_path) if inventory_path else None
    return results, inventory
