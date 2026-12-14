"""Adaptateur OpenVAS / Greenbone (exports CSV « Results » et XML).

Spécifications issues d'exports réels (voir tests/fixtures/openvas). Le rapport
XML (format « XML » de Greenbone, réponse GMP ``<report>``) est converti par
:func:`read_openvas_xml` en tableau aux colonnes de l'export CSV, puis suit le
même chemin. Règles :

* colonnes obligatoires : IP, CVSS, Severity, NVT Name, NVT OID, Timestamp ;
  toutes les autres sont facultatives (QoD, EPSS… selon les versions) ;
* ``Port`` / ``Port Protocol`` vides = détection au niveau de l'hôte ;
* ``CVEs`` : liste séparée par des virgules, souvent vide. Si elle est vide,
  les CVE sont cherchées dans ``NVT Name`` puis dans ``Specific Result``
  (certains exports mettent la CVE comme nom de détection) ;
* lignes « Log » (CVSS 0.0) exclues par défaut (option ``keep_log``) ;
  lignes « False Positive » (requalifiées par un override) toujours exclues ;
* ``Max Severity EPSS score/percentile`` ignorées : l'EPSS vient du flux FIRST ;
* ``CERTs`` et ``BIDs`` non conservées ;
* clé de détection : ``Result ID`` ; identifiant de scan : ``Task ID``. Une
  ligne identique déjà vue est un doublon ; un même ``Result ID`` réutilisé pour
  un autre résultat (exports anonymisés à la main) reçoit un identifiant dérivé.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pandas as pd

from priora.adapters import register
from priora.adapters.base import (
    CsvReadError,
    ScannerAdapter,
    iterparse_safe,
    stable_id,
    xml_reader,
)
from priora.models import Detection, extract_cves
from priora.texts import t

REQUIRED_COLUMNS = ("IP", "CVSS", "Severity", "NVT Name", "NVT OID", "Timestamp")
#: colonnes facultatives dont l'absence mérite un avertissement
USEFUL_OPTIONAL = ("CVEs", "Result ID", "Task ID", "Port", "Port Protocol", "Solution")


def parse_timestamp(value: str) -> datetime:
    """Accepte ``2021-05-26T20:50:18Z`` et ``2025-08-22T16:27:22+02:00``."""
    value = value.strip()
    if not value:
        raise ValueError("timestamp vide")
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value.replace(" ", "T", 1) if "T" not in value else value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_float(value: str) -> float | None:
    value = value.strip().replace(",", ".")
    if not value:
        return None
    return float(value)


def parse_port(value: str) -> int | None:
    value = value.strip()
    if not value.isdigit():  # vide, "general", "package"… : niveau hôte
        return None
    return int(value)


# --- rapport XML ---------------------------------------------------------------
XML_COLUMNS = ["IP", "Hostname", "Port", "Port Protocol", "CVSS", "Severity", "QoD",
               "NVT Name", "NVT OID", "CVEs", "Task ID", "Task Name", "Timestamp",
               "Result ID", "Solution", "Specific Result"]
#: éléments propres aux rapports Greenbone (``<report>`` est un nom trop courant)
GMP_MARKERS = {"gmp", "omp", "scan_run_status", "report_format"}


def _xml_result(result) -> dict[str, str]:
    def text(path: str) -> str:
        return (result.findtext(path) or "").strip()

    host = result.find("host")
    port, _, protocol = text("port").partition("/")
    if not port.isdigit():  # « general/tcp », « general/CPE-T » : niveau hôte
        port = protocol = ""
    cves = [ref.get("id", "") for ref in result.iterfind("nvt/refs/ref")
            if ref.get("type", "").lower() == "cve"]
    cves += extract_cves(text("nvt/cve"))  # anciens rapports : « CVE-…, CVE-… »
    tags = dict(part.split("=", 1) for part in text("nvt/tags").split("|") if "=" in part)
    return {
        "IP": (host.text or "").strip() if host is not None else "",
        "Hostname": text("host/hostname"), "Port": port, "Port Protocol": protocol,
        "CVSS": text("severity") or text("nvt/cvss_base"), "Severity": text("threat"),
        "QoD": text("qod/value"), "NVT Name": text("nvt/name") or text("name"),
        "NVT OID": (result.find("nvt").get("oid", "") if result.find("nvt") is not None
                    else ""),
        "CVEs": ",".join(dict.fromkeys(c for c in cves if c)),
        "Timestamp": text("creation_time") or text("modification_time"),
        "Result ID": result.get("id", ""),
        "Solution": text("nvt/solution") or tags.get("solution", "").strip(),
        "Specific Result": text("description"),
    }


@xml_reader("report")
def read_openvas_xml(raw: bytes) -> pd.DataFrame:
    """Rapport XML Greenbone : une ligne par ``<result>`` de ``<results>``.

    Les ``<result>`` imbriqués ailleurs (détection de produit…) sont ignorés.
    """
    rows: list[dict[str, str]] = []
    stack: list[str] = []
    task_id = task_name = fallback_date = ""
    greenbone = False
    for event, elem in iterparse_safe(raw):
        if event == "start":
            stack.append(elem.tag)
            greenbone = greenbone or elem.tag in GMP_MARKERS
            continue
        stack.pop()
        if elem.tag == "task" and elem.get("id") and not task_id:
            task_id, task_name = elem.get("id", ""), (elem.findtext("name") or "").strip()
        elif elem.tag in ("scan_start", "timestamp", "scan_end") and not fallback_date:
            fallback_date = (elem.text or "").strip()
        elif elem.tag == "result" and stack and stack[-1] == "results":
            rows.append(_xml_result(elem))
            elem.clear()
    if not greenbone:
        raise CsvReadError(t("warn.xml_unknown", root="report"))
    for row in rows:
        row.update({"Task ID": task_id, "Task Name": task_name,
                    "Timestamp": row["Timestamp"] or fallback_date})
    return pd.DataFrame(rows, columns=XML_COLUMNS, dtype=str)


@register
class OpenVASAdapter(ScannerAdapter):
    name = "openvas"
    label = "OpenVAS / Greenbone (CSV, XML)"
    detect_order = 10

    @classmethod
    def detect(cls, df: pd.DataFrame) -> bool:
        return set(REQUIRED_COLUMNS).issubset(df.columns)

    def parse(self, df: pd.DataFrame) -> list[Detection]:
        keep_log = bool(self.options.get("keep_log", False))
        missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
        if missing:
            raise ValueError(t("warn.missing_required", cols=", ".join(missing)))
        absent = [c for c in USEFUL_OPTIONAL if c not in df.columns]
        if absent:
            self.warn(t("warn.missing_optional", cols=", ".join(absent)))

        def col(row: dict[str, str], name: str) -> str:
            return (row.get(name) or "").strip()

        detections: list[Detection] = []
        seen: dict[str, tuple[str, ...]] = {}
        for index, row in enumerate(df.to_dict(orient="records"), start=2):
            ip = col(row, "IP")
            if not ip:
                self.skip("no_host")
                continue
            severity = col(row, "Severity")
            try:
                cvss = parse_float(col(row, "CVSS"))
            except ValueError:
                cvss = None
                self.warn(t("warn.bad_cvss", line=index, value=col(row, "CVSS")))
            if severity.lower() == "false positive":
                self.skip("false_positive")
                continue
            if not keep_log and severity.lower() == "log":
                self.skip("log")
                continue
            try:
                scan_date = parse_timestamp(col(row, "Timestamp"))
            except ValueError:
                self.skip("bad_date")
                self.warn(t("warn.bad_date", line=index, value=col(row, "Timestamp")))
                continue

            title = col(row, "NVT Name") or col(row, "NVT OID")
            oid = col(row, "NVT OID")
            # 1) colonne CVEs ; 2) nom de la détection ; 3) résultat spécifique
            cves = (
                extract_cves(col(row, "CVEs"))
                or extract_cves(title)
                or extract_cves(col(row, "Specific Result"))
            )
            scan_id = col(row, "Task ID") or f"openvas:{self.source_name or 'sans-task-id'}"
            signature = (ip, col(row, "Port"), oid, col(row, "Specific Result"))
            detection_id = col(row, "Result ID") or stable_id(scan_id, *signature)
            if detection_id in seen:
                if seen[detection_id] == signature:
                    self.skip("duplicate")
                    continue
                # identifiant réutilisé pour un autre résultat : identifiant dérivé
                self.warn(t("openvas.reused_id"))
                detection_id = stable_id(detection_id, *signature)
                if detection_id in seen:
                    self.skip("duplicate")
                    continue
            seen[detection_id] = signature
            try:
                detections.append(
                    Detection(
                        scanner=self.name,
                        scan_id=scan_id,
                        detection_id=detection_id,
                        host=ip,
                        hostname=col(row, "Hostname"),
                        port=parse_port(col(row, "Port")),
                        protocol=col(row, "Port Protocol") or None,
                        title=title,
                        scanner_finding_id=oid,
                        scanner_severity=severity,
                        cvss_score=cvss,
                        scan_date=scan_date,
                        solution=col(row, "Solution"),
                        cves=cves,
                        scan_name=col(row, "Task Name"),
                        source_file=self.source_name,
                    )
                )
            except ValueError as exc:
                self.skip("invalid")
                self.warn(t("warn.invalid_row", line=index, error=str(exc).splitlines()[0]))
        return detections
