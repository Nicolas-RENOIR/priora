"""Comparaison de scans : nouvelles, persistantes, corrigées.

La clé d'une vulnérabilité est (hôte, CVE) ou, sans CVE, (hôte, OID du
scanner). Une vulnérabilité absente du scan courant n'est « corrigée » que si
l'hôte a bien été rescanné ; sinon elle est « hôte non rescanné ».
"""

from __future__ import annotations

from collections.abc import Iterable

import pandas as pd

from priora.models import Detection

STATUSES = ("new", "persistent", "fixed", "not_rescanned")


def finding_key(det: Detection, cve: str | None) -> str:
    """Clé (hors hôte) d'une vulnérabilité : la CVE, sinon scanner:OID."""
    return cve or f"{det.scanner}:{det.scanner_finding_id or det.title}"


def detection_keys(det: Detection) -> list[str]:
    return [finding_key(det, c) for c in det.cves] or [finding_key(det, None)]


def scan_catalog(detections: Iterable[Detection]) -> pd.DataFrame:
    """Un scan par ligne : identifiant, scanner, nom, date, volumes."""
    rows: dict[str, dict] = {}
    for det in detections:
        row = rows.setdefault(det.scan_id, {
            "scan_id": det.scan_id, "scanner": det.scanner, "scan_name": det.scan_name,
            "scan_date": det.scan_date, "hosts": set(), "detections": 0, "files": set(),
        })
        row["scan_date"] = max(row["scan_date"], det.scan_date)
        row["hosts"].add(det.host)
        row["detections"] += 1
        if det.source_file:
            row["files"].add(det.source_file)
    out = pd.DataFrame([
        {**r, "hosts": len(r["hosts"]), "files": ", ".join(sorted(r["files"]))}
        for r in rows.values()
    ], columns=["scan_id", "scanner", "scan_name", "scan_date", "hosts", "detections", "files"])
    return out.sort_values("scan_date").reset_index(drop=True)


def default_pair(catalog: pd.DataFrame) -> tuple[list[str], list[str]] | None:
    """Par défaut : le dernier scan (courant) contre le scan précédent du MÊME scanner.

    À défaut de deux scans d'un même scanner : les deux scans les plus récents.
    """
    if len(catalog) < 2:
        return None
    ordered = catalog.sort_values("scan_date").reset_index(drop=True)
    for i in range(len(ordered) - 1, 0, -1):
        current = ordered.iloc[i]
        previous = ordered.iloc[:i]
        same = previous[previous["scanner"] == current["scanner"]]
        if len(same):
            return [same.iloc[-1]["scan_id"]], [current["scan_id"]]
    return [ordered.iloc[-2]["scan_id"]], [ordered.iloc[-1]["scan_id"]]


def _index(detections: Iterable[Detection]) -> tuple[dict[tuple[str, str], dict], set[str]]:
    keys: dict[tuple[str, str], dict] = {}
    hosts: set[str] = set()
    for det in detections:
        hosts.add(det.host)
        for key in detection_keys(det):
            keys.setdefault((det.host, key), {"title": det.title, "hostname": det.hostname,
                                              "cvss": det.cvss_score})
    return keys, hosts


def compare_scans(
    detections: Iterable[Detection],
    baseline_ids: Iterable[str],
    current_ids: Iterable[str],
) -> pd.DataFrame:
    detections = list(detections)
    baseline_ids, current_ids = set(baseline_ids), set(current_ids)
    base, _ = _index(d for d in detections if d.scan_id in baseline_ids)
    cur, cur_hosts = _index(d for d in detections if d.scan_id in current_ids)
    rows = []
    for host, key in sorted(set(base) | set(cur)):
        info = cur.get((host, key)) or base[(host, key)]
        if (host, key) in base and (host, key) in cur:
            status = "persistent"
        elif (host, key) in cur:
            status = "new"
        elif host in cur_hosts:
            status = "fixed"
        else:
            status = "not_rescanned"
        rows.append({
            "host": host, "hostname": info["hostname"], "key": key,
            "cve": key if key.startswith("CVE-") else "", "title": info["title"],
            "cvss": info["cvss"], "status": status,
        })
    return pd.DataFrame(rows, columns=["host", "hostname", "key", "cve", "title", "cvss", "status"])


def summarize(comparison: pd.DataFrame) -> dict[str, int]:
    counts = comparison["status"].value_counts().to_dict() if len(comparison) else {}
    return {s: int(counts.get(s, 0)) for s in STATUSES}

