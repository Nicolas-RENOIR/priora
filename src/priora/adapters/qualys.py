"""Adaptateur Qualys VM / VMDR : exports CSV et XML.

Spécifications issues d'exports réels publics (voir tests/fixtures/qualys). Un
même adaptateur lit toutes les variantes, reconnues d'après leurs colonnes :

* **CSV « Vulnerabilities » de VMDR** : ``IP``, ``DNS``, ``NetBIOS``, ``QID``,
  ``Title``, ``Vuln Status``, ``Type``, ``Severity`` (1 à 5), ``Port``,
  ``Protocol``, ``First Detected`` / ``Last Detected`` (« 05/25/2021 07:36:58 »,
  mois en premier), ``CVE ID``, ``CVSS3 Base`` (« 8.1 (AV:N/…) »)…
* **CSV « Scan Results »** : mêmes colonnes, sans date par ligne, souvent précédées
  d'un bloc de présentation (titre, société, paramètres) que la lecture CSV ignore.
  La date du scan est alors demandée (option ``scan_date``) ;
* **CSV de rapport PCI** (colonnes en majuscules) : ``IP``, ``HOSTNAME``,
  ``LAST SCAN`` (« 22/09/2022 13:01 », jour en premier), ``QID``, ``VULN TITLE``,
  ``TYPE``, ``SEVERITY`` / ``Q_SEVERITY``, ``CVSS_BASE``, ``CVEID``…
* **XML « SCAN »** (résultats de scan exportés de l'interface web) et
  **XML « ASSET_DATA_REPORT »** (rapport de scan par modèle) : convertis en tableau
  par :func:`read_scan_xml` et :func:`read_asset_data_report`, puis lus comme un CSV.

Règles communes :

* gravité Qualys 1 à 5 : 5 Critical, 4 High, 3 Medium, 1-2 Low (vocabulaire de la
  politique de priorisation) ;
* type « Ig » (information gathered) : pas une vulnérabilité, exclu par défaut
  (option ``keep_log``) ; « Practice » / « Potential » (vulnérabilité potentielle)
  conservé ;
* état « Fixed » : vulnérabilité corrigée, exclue ;
* CVSS : v3.1, puis v3, puis v2 ; la note entre parenthèses est ignorée ;
* textes Qualys en HTML (``<P>``, ``<BR>``…) convertis en texte brut.
"""

from __future__ import annotations

import html
import re
from datetime import UTC, datetime

import pandas as pd

from priora.adapters import register
from priora.adapters.base import (
    ScannerAdapter,
    ask_scan_date,
    iterparse_safe,
    option_date,
    stable_id,
    xml_reader,
)
from priora.models import Detection, extract_cves
from priora.texts import t

# Colonnes candidates par champ, en minuscules (les exports varient en casse)
IP = ("ip",)
HOSTNAME = ("dns", "fqdn", "hostname", "netbios")
QID = ("qid",)
TITLE = ("title", "vuln title")
TYPE = ("type",)
SEVERITY = ("severity", "q_severity")
PORT = ("port",)
PROTOCOL = ("protocol",)
CVE = ("cve id", "cveid")
CVSS = ("cvss3.1 base", "cvss3 base", "cvss3_base", "cvss3.1", "cvss3", "cvss base", "cvss_base",
        "cvss")
SOLUTION = ("solution",)
STATUS = ("vuln status",)
SCAN_ID = ("scan reference",)
SCAN_NAME = ("scan title",)
#: dates : (colonne, jour en premier ?)
DATES = (("last detected", False), ("last scan", True), ("first detected", False))

SEVERITY_NAMES = {"5": "Critical", "4": "High", "3": "Medium", "2": "Low", "1": "Low",
                  "urgent": "Critical", "critical": "Critical", "serious": "High",
                  "high": "High", "medium": "Medium", "low": "Low", "minimal": "Low"}
SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
INFO_TYPES = {"ig", "info", "information gathered", "information"}
NO_HOSTNAME = "no registered hostname"
_SCORE = re.compile(r"^\s*(\d+(?:[.,]\d+)?)")


def parse_score(value: str) -> float | None:
    """« 8.1 (AV:N/…) » → 8.1 ; vide ou « - » → None."""
    match = _SCORE.match(value)
    if not match:
        if value.strip() in ("", "-", "N/A"):
            return None
        raise ValueError(value)
    score = float(match.group(1).replace(",", "."))
    if not 0 <= score <= 10:
        raise ValueError(value)
    return score


def parse_date(value: str, dayfirst: bool = False) -> datetime:
    """ISO 8601, ou « MM/JJ/AAAA HH:MM[:SS] » (« JJ/MM/AAAA » si ``dayfirst``)."""
    value = value.strip()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        pass
    day_month = "%d/%m/%Y" if dayfirst else "%m/%d/%Y"
    for fmt in (f"{day_month} %H:%M:%S", f"{day_month} %H:%M", day_month):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise ValueError(value)


def plain_text(value: str) -> str:
    """Texte Qualys (HTML simple) en texte brut."""
    text = re.sub(r"<\s*(br|p|li)\b[^>]*>", "\n", value, flags=re.I)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return re.sub(r"[ \t]*\n[\s]*", "\n", text).strip()


# --- XML ------------------------------------------------------------------------
XML_COLUMNS = ["IP", "DNS", "NetBIOS", "FQDN", "QID", "Title", "Type", "Severity", "Port",
               "Protocol", "SSL", "CVE ID", "CVSS3 Base", "CVSS Base", "Solution",
               "Vuln Status", "Last Detected", "Scan Title", "Scan Reference"]
#: sections du XML « SCAN » et type Qualys correspondant
SCAN_SECTIONS = {"VULN": "Vuln", "PRACTICE": "Practice", "INFO": "Ig", "SERVICE": "Ig"}


def _text(elem, path: str) -> str:
    return (elem.findtext(path) or "").strip()


def _frame(rows: list[dict[str, str]]) -> pd.DataFrame:
    """Tableau aux colonnes fixes ; un export sans résultat donne un tableau vide."""
    return pd.DataFrame([{c: row.get(c, "") for c in XML_COLUMNS} for row in rows],
                        columns=XML_COLUMNS, dtype=str)


@xml_reader("SCAN")
def read_scan_xml(raw: bytes) -> pd.DataFrame:
    """XML de résultats de scan : ``IP`` > ``VULNS`` (ou ``PRACTICES``, ``INFOS``,
    ``SERVICES``) > ``CAT`` > ``VULN`` (ou ``PRACTICE``, ``INFO``, ``SERVICE``)."""
    rows: list[dict[str, str]] = []
    scan = {"Scan Reference": "", "Scan Title": "", "Last Detected": ""}
    for event, elem in iterparse_safe(raw, allow_dtd=True):
        if event == "start":
            if elem.tag == "SCAN":
                scan["Scan Reference"] = elem.get("value", "")
            continue
        if elem.tag == "KEY" and elem.get("value") in ("DATE", "TITLE"):
            column = "Last Detected" if elem.get("value") == "DATE" else "Scan Title"
            scan[column] = (elem.text or "").strip()
        elif elem.tag == "IP":
            name = elem.get("name", "")
            host = {"IP": elem.get("value", ""),
                    "DNS": "" if name.lower() == NO_HOSTNAME else name}
            for cat in elem.iter("CAT"):
                for item in cat:
                    kind = SCAN_SECTIONS.get(item.tag)
                    if kind is None:
                        continue
                    cves = [c.strip() for c in item.get("cveid", "").split(",") if c.strip()]
                    cves += [_text(c, "ID") for c in item.iterfind("CVE_ID_LIST/CVE_ID")]
                    rows.append(scan | host | {
                        "FQDN": cat.get("fqdn", ""), "QID": item.get("number", ""),
                        "Title": _text(item, "TITLE"), "Type": kind,
                        "Severity": item.get("severity", ""), "Port": cat.get("port", ""),
                        "Protocol": cat.get("protocol", ""), "CVE ID": ", ".join(cves),
                        "CVSS3 Base": _text(item, "CVSS3_BASE"),
                        "CVSS Base": _text(item, "CVSS_BASE"),
                        "Solution": _text(item, "SOLUTION")})
            elem.clear()
    return _frame(rows)


@xml_reader("ASSET_DATA_REPORT")
def read_asset_data_report(raw: bytes) -> pd.DataFrame:
    """Rapport par modèle : détections par hôte (``HOST_LIST``), détails des QID
    dans le glossaire (``GLOSSARY``), en fin de fichier."""
    found: list[dict[str, str]] = []
    details: dict[str, dict[str, str]] = {}
    generated = ""
    for event, elem in iterparse_safe(raw, allow_dtd=True):
        if event == "start":
            continue
        if elem.tag == "GENERATION_DATETIME":
            generated = (elem.text or "").strip()
        elif elem.tag == "HOST":
            host = {"IP": _text(elem, "IP"), "DNS": _text(elem, "DNS"),
                    "NetBIOS": _text(elem, "NETBIOS"), "FQDN": _text(elem, "FQDN")}
            found.extend(host | {
                "QID": _text(info, "QID"), "Type": _text(info, "TYPE"),
                "Port": _text(info, "PORT"), "Protocol": _text(info, "PROTOCOL"),
                "SSL": _text(info, "SSL"), "Vuln Status": _text(info, "VULN_STATUS"),
                "Last Detected": _text(info, "LAST_FOUND")}
                for info in elem.iterfind("VULN_INFO_LIST/VULN_INFO"))
            elem.clear()
        elif elem.tag == "VULN_DETAILS":
            details[_text(elem, "QID")] = {
                "Title": _text(elem, "TITLE"), "Severity": _text(elem, "SEVERITY"),
                "CVE ID": ", ".join(_text(c, "ID") for c in elem.iterfind("CVE_ID_LIST/CVE_ID")),
                "CVSS3 Base": _text(elem, "CVSS3_SCORE/CVSS3_BASE"),
                "CVSS Base": _text(elem, "CVSS_SCORE/CVSS_BASE"),
                "Solution": _text(elem, "SOLUTION")}
            elem.clear()
    rows = [row | details.get(row["QID"], {}) | {"Last Detected": row["Last Detected"]
                                                 or generated} for row in found]
    return _frame(rows)


# --- adaptateur -----------------------------------------------------------------------
@register
class QualysAdapter(ScannerAdapter):
    name = "qualys"
    label = "Qualys VM / VMDR (CSV, XML)"
    detect_order = 20

    @staticmethod
    def _columns(df: pd.DataFrame) -> dict[str, str]:
        """Nom en minuscules → nom réel de la colonne."""
        return {str(c).strip().lower(): c for c in df.columns}

    @classmethod
    def detect(cls, df: pd.DataFrame) -> bool:
        columns = cls._columns(df)
        return ({"ip", "qid", "severity"} <= columns.keys()
                and any(c in columns for c in TITLE))

    @classmethod
    def has_dates(cls, df: pd.DataFrame) -> bool:
        return any(name in cls._columns(df) for name, _ in DATES)

    @classmethod
    def streamlit_options(cls, file_key: str, df: pd.DataFrame) -> dict:
        """Demande la date du scan quand l'export n'en contient pas (Scan Results)."""
        return {} if cls.has_dates(df) else ask_scan_date(file_key)

    def parse(self, df: pd.DataFrame) -> list[Detection]:
        keep_log = bool(self.options.get("keep_log", False))
        columns = self._columns(df)
        if not ({"ip", "qid"} <= columns.keys() and any(c in columns for c in TITLE)):
            raise ValueError(t("warn.missing_required", cols="IP, QID, Title"))
        given_date = option_date(self.options.get("scan_date"))
        if not self.has_dates(df) and given_date is None:
            self.warn(t("scan_date.missing"))
        if not any(c in columns for c in CVE):
            self.warn(t("warn.missing_optional", cols="CVE ID"))
        now = datetime.now(UTC)
        default_scan = f"{self.name}:{self.source_name or 'import'}"

        def first(row: dict, names: tuple[str, ...]) -> str:
            for name in names:
                value = str(row.get(columns.get(name, ""), "") or "").strip()
                if value:
                    return value
            return ""

        groups: dict[str, dict] = {}
        for index, row in enumerate(df.to_dict(orient="records"), start=2):
            if not any(str(v).strip() for v in row.values()):
                self.skip("empty")
                continue
            ip = first(row, IP)
            if not ip:
                self.skip("no_host")
                continue
            if first(row, STATUS).lower() == "fixed":
                self.skip("fixed")
                continue
            kind = first(row, TYPE)
            raw_severity = first(row, SEVERITY)
            severity = SEVERITY_NAMES.get(raw_severity.lower(), raw_severity)
            if kind.lower() in INFO_TYPES:
                if not keep_log:
                    self.skip("info_gathered")
                    continue
                severity = "Info"
            raw_date, dayfirst = next(((first(row, (name,)), d) for name, d in DATES
                                       if first(row, (name,))), ("", False))
            try:
                scan_date = (parse_date(raw_date, dayfirst) if raw_date
                             else (given_date or now))
            except ValueError:
                self.skip("bad_date")
                self.warn(t("warn.bad_date", line=index, value=raw_date))
                continue
            cvss = self._score(row, first, index)
            hostname = first(row, HOSTNAME)
            if hostname.lower() == NO_HOSTNAME:
                hostname = ""
            title = first(row, TITLE)
            qid = first(row, QID)
            port, protocol = first(row, PORT), first(row, PROTOCOL)
            scan_id = first(row, SCAN_ID) or default_scan
            cves = extract_cves(first(row, CVE)) or extract_cves(title)
            key = stable_id(scan_id, ip, port, protocol.lower(), qid,
                            str(row.get(columns.get("ssl", ""), "")),
                            str(row.get(columns.get("instance", ""), "")))
            group = groups.get(key)
            if group is None:
                groups[key] = {
                    "line": index, "scan_id": scan_id, "host": ip, "hostname": hostname,
                    "port": int(port) if port.isdigit() and port != "0" else None,
                    "protocol": protocol or None, "qid": qid, "title": title or qid,
                    "severity": severity, "cvss": cvss, "scan_date": scan_date,
                    "solution": plain_text(first(row, SOLUTION)), "cves": cves,
                    "scan_name": first(row, SCAN_NAME)}
                continue
            self.skip("duplicate")
            group["cves"] += cves
            if cvss is not None and (group["cvss"] is None or cvss > group["cvss"]):
                group["cvss"] = cvss
            if SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(group["severity"], -1):
                group["severity"] = severity
            group["scan_date"] = max(group["scan_date"], scan_date)

        detections: list[Detection] = []
        for key, g in groups.items():
            try:
                detections.append(Detection(
                    scanner=self.name, scan_id=g["scan_id"], detection_id=key, host=g["host"],
                    hostname=g["hostname"], port=g["port"], protocol=g["protocol"],
                    title=g["title"], scanner_finding_id=g["qid"],
                    scanner_severity=g["severity"], cvss_score=g["cvss"],
                    scan_date=g["scan_date"], solution=g["solution"], cves=g["cves"],
                    scan_name=g["scan_name"], source_file=self.source_name))
            except ValueError as exc:
                self.skip("invalid")
                self.warn(t("warn.invalid_row", line=g["line"], error=str(exc).splitlines()[0]))
        return detections

    def _score(self, row: dict, first, line: int) -> float | None:
        """Premier score CVSS lisible, v3.1 puis v3 puis v2."""
        for name in CVSS:
            raw = first(row, (name,))
            if not raw:
                continue
            try:
                score = parse_score(raw)
            except ValueError:
                self.warn(t("warn.bad_cvss", line=line, value=raw))
                continue
            if score is not None:
                return score
        return None
