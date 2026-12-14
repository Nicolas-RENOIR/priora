"""Adaptateur Nessus / Tenable : exports CSV et fichiers ``.nessus``.

Spécifications issues d'exports réels publics (voir tests/fixtures/nessus et
tests/fixtures/tenable). Un même adaptateur lit toutes les variantes, reconnues
d'après leurs colonnes :

* **Nessus Professional / Manager, CSV** : ``Plugin ID``, ``CVE``, ``CVSS`` ou
  ``CVSS v2.0 Base Score``, ``Risk``, ``Host``, ``Protocol``, ``Port``, ``Name``…
  Colonnes facultatives : ``CVSS v3.0 Base Score``, ``CVSS v4.0 Base Score``…
  Cet export **ne contient pas de date de scan** : la date est demandée
  (option ``scan_date``), sinon la date d'import est utilisée ;
* **Tenable Security Center, CSV** : ``Plugin``, ``Plugin Name``, ``Severity``,
  ``IP Address``, ``DNS Name``, ``NetBIOS Name``, ``Last Observed``
  (« Oct 17, 2024 17:24:54 UTC »), ``CVSS V3 Base Score``…
* **Tenable Vulnerability Management, CSV classique** : colonnes Nessus plus
  ``IP Address``, ``FQDN``, ``Vulnerability State``, ``Host Start``/``Host End``,
  ``Last Found``, ``CVSS3 Base Score``, ``Severity`` (0 à 4)…
* **Tenable Vulnerability Management, nouvel export** (souvent séparé par ``;``) :
  ``asset.display_ipv4_address``, ``definition.id``, ``definition.name``,
  ``definition.cve``, ``definition.cvss3.base_score``, ``severity``, ``state``,
  ``last_seen``…
* **Fichier .nessus (XML NessusClientData_v2)** : converti en tableau par
  :func:`read_nessus_xml` (une ligne par ``ReportItem``), puis lu comme un CSV.

Règles communes :

* Nessus répète la ligne pour chaque CVE d'un même plugin : les lignes de même
  (scan, hôte, port, protocole, plugin) sont regroupées en une seule détection ;
* gravité « None » / « Info » / 0 : ligne informative, exclue par défaut
  (option ``keep_log``, comme les lignes « Log » d'OpenVAS) ;
* état « Fixed » (Tenable) : vulnérabilité corrigée, exclue ;
* CVSS : v3 de préférence, puis v4, puis v2. Certains exports écrivent le score
  sans séparateur décimal (« 75 » pour 7,5) : il est ramené sur 10 ;
* port 0 = détection au niveau de l'hôte ;
* hôte : l'adresse IP si l'export la donne, le nom (FQDN, DNS, NetBIOS) en complément.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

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

#: colonnes candidates par champ, dans l'ordre de préférence (toutes variantes)
PLUGIN = ("Plugin ID", "Plugin", "definition.id")
TITLE = ("Name", "Plugin Name", "definition.name")
IP = ("IP Address", "asset.display_ipv4_address", "asset.display_ipv6_address")
HOSTNAME = ("FQDN", "DNS Name", "asset.display_fqdn", "asset.host_name", "NetBios",
            "NetBIOS Name", "asset.netbios_name", "asset.name")
PORT = ("Port", "port")
PROTOCOL = ("Protocol", "protocol")
SEVERITY = ("Risk", "Severity", "severity", "definition.severity", "Risk Factor")
CVE = ("CVE", "definition.cve")
CVSS3 = ("CVSS v3.0 Base Score", "CVSS V3 Base Score", "CVSS3 Base Score",
         "definition.cvss3.base_score")
CVSS4 = ("CVSS v4.0 Base Score", "CVSS V4 Base Score", "CVSS4 Base Score",
         "definition.cvss4.base_score")
CVSS2 = ("CVSS v2.0 Base Score", "CVSS V2 Base Score", "CVSS Base Score", "CVSS",
         "definition.cvss2.base_score")
SOLUTION = ("Solution", "Steps to Remediate", "definition.solution")
#: date de la détection : fin du scan de l'hôte, sinon dernière observation
DATE = ("Host End", "Host Start", "Last Observed", "Last Found", "last_seen")
STATE = ("Vulnerability State", "state")
SCAN_ID = ("Host Scan ID", "scan.id")
SCAN_NAME = ("Scan Name",)

SEVERITY_NAMES = {"0": "Info", "1": "Low", "2": "Medium", "3": "High", "4": "Critical",
                  "none": "Info", "info": "Info", "informational": "Info", "low": "Low",
                  "medium": "Medium", "high": "High", "critical": "Critical"}
SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

#: fuseaux nommés des dates Tenable Security Center (« Jan 5, 2021 10:24:08 MST »)
TZ_OFFSETS = {"UTC": 0, "GMT": 0, "Z": 0, "EST": -5, "EDT": -4, "CST": -6, "CDT": -5,
              "MST": -7, "MDT": -6, "PST": -8, "PDT": -7, "AKST": -9, "AKDT": -8,
              "HST": -10, "WET": 0, "WEST": 1, "CET": 1, "CEST": 2, "EET": 2, "EEST": 3,
              "BST": 1, "IST": 5.5, "JST": 9, "AEST": 10, "AEDT": 11}
_NAMED_TZ = re.compile(r"^(.*\d)\s+([A-Z]{1,5})$")
_TEXT_FORMATS = ("%b %d, %Y %H:%M:%S", "%a %b %d %H:%M:%S %Y", "%b %d, %Y")


def first(row: dict[str, str], names: tuple[str, ...]) -> str:
    """Première valeur non vide parmi les colonnes candidates."""
    for name in names:
        value = (row.get(name) or "").strip()
        if value:
            return value
    return ""


def parse_score(value: str) -> float | None:
    """Score CVSS sur 10 ; « 75 » (export sans décimale) devient 7,5."""
    value = value.strip().replace(",", ".")
    if not value:
        return None
    score = float(value)
    if 10 < score <= 100:
        score /= 10
    if not 0 <= score <= 10:
        raise ValueError(value)
    return round(score, 1)


def parse_date(value: str) -> datetime:
    """Dates Nessus et Tenable : ISO 8601, horodatage Unix ou texte anglais."""
    value = value.strip()
    if not value:
        raise ValueError("date vide")
    if value.isdigit():
        return datetime.fromtimestamp(int(value), UTC)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        pass
    offset, text = 0.0, value
    if match := _NAMED_TZ.match(value):
        if match.group(2) not in TZ_OFFSETS:
            raise ValueError(value)
        text, offset = match.group(1), TZ_OFFSETS[match.group(2)]
    for fmt in _TEXT_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return (parsed - timedelta(hours=offset)).replace(tzinfo=UTC)
    raise ValueError(value)


def _is_ip(value: str) -> bool:
    return bool(re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+:[0-9a-fA-F:.]*", value))


# --- fichiers .nessus ---------------------------------------------------------
XML_COLUMNS = ["Plugin ID", "Name", "Risk", "Host", "IP Address", "FQDN", "NetBios",
               "Protocol", "Port", "CVE", "CVSS v3.0 Base Score", "CVSS v4.0 Base Score",
               "CVSS v2.0 Base Score", "Solution", "Synopsis", "Host Start", "Host End",
               "Scan Name"]


def _xml_date(props: dict[str, str], name: str) -> str:
    """Date d'un hôte : horodatage Unix si présent, sinon le texte (« Wed Mar 23 … »)."""
    stamp = props.get(f"{name}_TIMESTAMP", "")
    if stamp.isdigit():
        return datetime.fromtimestamp(int(stamp), UTC).isoformat()
    return props.get(name, "")


@xml_reader("NessusClientData_v2")
def read_nessus_xml(raw: bytes) -> pd.DataFrame:
    """Aplatit un fichier .nessus : une ligne par ``ReportItem``.

    Lecture en flux (fichiers volumineux) et sécurisée par defusedxml : entités,
    DTD et références externes sont refusées.
    """
    rows: list[dict[str, str]] = []
    report = ""
    for event, elem in iterparse_safe(raw):
        if event == "start":
            if elem.tag == "Report":
                report = elem.get("name", "")
            continue
        if elem.tag == "Policy":
            elem.clear()
        elif elem.tag == "ReportHost":
            props = {tag.get("name", ""): (tag.text or "").strip()
                     for tag in elem.iterfind("HostProperties/tag")}
            host = {"Host": elem.get("name", ""), "IP Address": props.get("host-ip", ""),
                    "FQDN": props.get("host-fqdn", "") or props.get("host-rdns", ""),
                    "NetBios": props.get("netbios-name", ""),
                    "Host Start": _xml_date(props, "HOST_START"),
                    "Host End": _xml_date(props, "HOST_END"), "Scan Name": report}
            for item in elem.iterfind("ReportItem"):
                def text(tag: str, item=item) -> str:
                    return (item.findtext(tag) or "").strip()
                rows.append(host | {
                    "Plugin ID": item.get("pluginID", ""),
                    "Name": item.get("pluginName", "") or text("plugin_name"),
                    "Risk": SEVERITY_NAMES.get(item.get("severity", ""), "")
                    or text("risk_factor"),
                    "Protocol": item.get("protocol", ""), "Port": item.get("port", ""),
                    "CVE": ",".join((c.text or "").strip() for c in item.iterfind("cve")),
                    "CVSS v3.0 Base Score": text("cvss3_base_score"),
                    "CVSS v4.0 Base Score": text("cvss4_base_score"),
                    "CVSS v2.0 Base Score": text("cvss_base_score"),
                    "Solution": text("solution"), "Synopsis": text("synopsis"),
                })
            elem.clear()
    return pd.DataFrame(rows, columns=XML_COLUMNS, dtype=str)  # vide si aucun résultat


# --- adaptateur ---------------------------------------------------------------
def _has(df: pd.DataFrame, names: tuple[str, ...]) -> bool:
    return any(name in df.columns for name in names)


@register
class NessusAdapter(ScannerAdapter):
    name = "nessus"
    label = "Nessus / Tenable (CSV, .nessus)"
    detect_order = 15

    @classmethod
    def detect(cls, df: pd.DataFrame) -> bool:
        columns = set(df.columns)
        nessus = {"Plugin ID", "Name", "Host", "Port"} <= columns
        security_center = {"Plugin", "Plugin Name", "IP Address", "Port"} <= columns
        vm_export = ({"definition.id", "definition.name", "port"} <= columns
                     and _has(df, IP))
        return nessus or security_center or vm_export

    @classmethod
    def has_dates(cls, df: pd.DataFrame) -> bool:
        return _has(df, DATE)

    @classmethod
    def streamlit_options(cls, file_key: str, df: pd.DataFrame) -> dict:
        """Demande la date du scan quand l'export n'en contient pas (CSV Nessus)."""
        return {} if cls.has_dates(df) else ask_scan_date(file_key)

    def parse(self, df: pd.DataFrame) -> list[Detection]:
        keep_log = bool(self.options.get("keep_log", False))
        if not _has(df, PLUGIN) or not _has(df, TITLE):
            raise ValueError(t("warn.missing_required", cols="Plugin ID, Name"))
        given_date = option_date(self.options.get("scan_date"))
        if not self.has_dates(df) and given_date is None:
            self.warn(t("scan_date.missing"))
        if not _has(df, CVE):
            self.warn(t("warn.missing_optional", cols="CVE"))
        now = datetime.now(UTC)
        default_scan = f"{self.name}:{self.source_name or 'import'}"

        groups: dict[str, dict] = {}
        for index, row in enumerate(df.to_dict(orient="records"), start=2):
            if not any(str(v).strip() for v in row.values()):
                self.skip("empty")
                continue
            ip, named = first(row, IP), first(row, HOSTNAME)
            listed = (row.get("Host") or "").strip()  # IP ou nom selon l'export
            host = ip or listed or named
            if not host:
                self.skip("no_host")
                continue
            hostname = named or (listed if listed and listed != host else "")
            hostname = hostname.rsplit("\\", 1)[-1]  # NetBIOS « DOMAINE\\NOM »
            if hostname and _is_ip(hostname):
                hostname = ""
            if first(row, STATE).lower() == "fixed":
                self.skip("fixed")
                continue
            raw_severity = first(row, SEVERITY)
            severity = SEVERITY_NAMES.get(raw_severity.lower(), raw_severity)
            if severity == "Info" and not keep_log:
                self.skip("info")
                continue
            cvss = self._score(row, index)
            raw_date = first(row, DATE)
            try:
                scan_date = parse_date(raw_date) if raw_date else (given_date or now)
            except (ValueError, OverflowError):
                self.skip("bad_date")
                self.warn(t("warn.bad_date", line=index, value=raw_date))
                continue
            port, protocol, plugin = first(row, PORT), first(row, PROTOCOL), first(row, PLUGIN)
            scan_id = first(row, SCAN_ID) or default_scan
            key = stable_id(scan_id, host.lower(), port, protocol.lower(), plugin)
            group = groups.get(key)
            if group is None:
                groups[key] = {
                    "line": index, "scan_id": scan_id, "host": host, "hostname": hostname,
                    "port": int(port) if port.isdigit() and port != "0" else None,
                    "protocol": protocol or None, "plugin": plugin,
                    "title": first(row, TITLE) or plugin, "severity": severity, "cvss": cvss,
                    "scan_date": scan_date, "solution": first(row, SOLUTION),
                    "cves": extract_cves(first(row, CVE)), "scan_name": first(row, SCAN_NAME),
                }
                continue
            # même plugin sur le même port : Nessus répète la ligne pour chaque CVE
            group["cves"] += extract_cves(first(row, CVE))
            if cvss is not None and (group["cvss"] is None or cvss > group["cvss"]):
                group["cvss"] = cvss
            if SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(group["severity"], -1):
                group["severity"] = severity
            group["scan_date"] = max(group["scan_date"], scan_date)
            group["hostname"] = group["hostname"] or hostname

        detections: list[Detection] = []
        for key, g in groups.items():
            try:
                detections.append(Detection(
                    scanner=self.name, scan_id=g["scan_id"], detection_id=key,
                    host=g["host"], hostname=g["hostname"], port=g["port"],
                    protocol=g["protocol"], title=g["title"], scanner_finding_id=g["plugin"],
                    scanner_severity=g["severity"], cvss_score=g["cvss"],
                    scan_date=g["scan_date"], solution=g["solution"], cves=g["cves"],
                    scan_name=g["scan_name"], source_file=self.source_name,
                ))
            except ValueError as exc:
                self.skip("invalid")
                self.warn(t("warn.invalid_row", line=g["line"], error=str(exc).splitlines()[0]))
        return detections

    def _score(self, row: dict[str, str], line: int) -> float | None:
        """CVSS v3, sinon v4, sinon v2 ; une valeur illisible est signalée et ignorée."""
        for names in (CVSS3, CVSS4, CVSS2):
            raw = first(row, names)
            if not raw:
                continue
            try:
                return parse_score(raw)
            except ValueError:
                self.warn(t("warn.bad_cvss", line=line, value=raw))
        return None
