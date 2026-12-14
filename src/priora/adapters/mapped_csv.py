"""Adaptateur générique « CSV mappé » : importer un export sans écrire de code.

L'utilisateur décrit dans un fichier YAML la correspondance entre les colonnes
de son export et le modèle commun (voir ``config/mappings/README.md`` et
l'exemple ``config/mappings/exemple_autre_scanner.yaml``).

Les correspondances placées dans ``config/mappings/`` qui déclarent
``detect.required_columns`` sont reconnues automatiquement à l'import.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
import yaml
from pydantic import BaseModel, Field, field_validator

from priora.adapters import register
from priora.adapters.base import ScannerAdapter, stable_id
from priora.models import Detection, extract_cves
from priora.paths import config_dir
from priora.texts import t

NUMBER_RE = re.compile(r"\d+(?:[.,]\d+)?")


class ColumnMap(BaseModel):
    """Champ du modèle commun -> nom de colonne dans l'export."""

    host: str
    title: str
    cve: str | None = None
    cvss: str | None = None
    severity: str | None = None
    port: str | None = None
    protocol: str | None = None
    date: str | None = None
    hostname: str | None = None
    finding_id: str | None = None
    solution: str | None = None
    scan_id: str | None = None
    detection_id: str | None = None


class DetectRule(BaseModel):
    required_columns: list[str] = Field(default_factory=list)


class MappingOptions(BaseModel):
    #: format strptime de la colonne date ; vide = ISO 8601 puis détection souple
    date_format: str | None = None
    #: pour la détection souple : 03/04/2025 = 3 avril (true) ou 4 mars (false)
    dayfirst: bool = True
    #: traduction des valeurs de sévérité (ex. {"4": "High", "5": "Critical"})
    severity_map: dict[str, str] = Field(default_factory=dict)
    #: valeurs de sévérité (après traduction) à exclure, comme les « Log » d'OpenVAS
    exclude_severities: list[str] = Field(default_factory=list)
    #: chercher les CVE dans le titre si la colonne CVE est vide
    cve_from_title: bool = True

    @field_validator("severity_map", mode="before")
    @classmethod
    def _keys_as_str(cls, value: Any) -> Any:
        return {str(k): str(v) for k, v in (value or {}).items()}


class ColumnMapping(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]+$", description="stocké dans Detection.scanner")
    label: str = ""
    detect: DetectRule = Field(default_factory=DetectRule)
    columns: ColumnMap
    options: MappingOptions = Field(default_factory=MappingOptions)

    @property
    def display(self) -> str:
        return self.label or self.name

    def used_columns(self) -> list[str]:
        return [v for v in self.columns.model_dump().values() if v]

    def matches(self, df: pd.DataFrame) -> bool:
        required = self.detect.required_columns
        return bool(required) and set(required).issubset(df.columns)


def mappings_dir() -> Path:
    return config_dir() / "mappings"


def load_mapping(source: str | Path | bytes | dict) -> ColumnMapping:
    """Charge une correspondance depuis un chemin, du YAML brut ou un dict."""
    if isinstance(source, dict):
        return ColumnMapping.model_validate(source)
    if isinstance(source, bytes):
        return ColumnMapping.model_validate(yaml.safe_load(source.decode("utf-8-sig")))
    path = Path(source)
    with path.open(encoding="utf-8") as fh:
        return ColumnMapping.model_validate(yaml.safe_load(fh))


def available_mappings(folder: Path | None = None) -> dict[str, ColumnMapping]:
    folder = folder or mappings_dir()
    out: dict[str, ColumnMapping] = {}
    for path in sorted(folder.glob("*.y*ml")) if folder.is_dir() else []:
        try:
            mapping = load_mapping(path)
        except Exception:  # une correspondance invalide ne bloque pas les autres
            continue
        out[path.stem] = mapping
    return out


def parse_date(value: str, options: MappingOptions) -> datetime:
    value = value.strip()
    if options.date_format:
        parsed = datetime.strptime(value, options.date_format)
    else:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = pd.to_datetime(value, dayfirst=options.dayfirst).to_pydatetime()
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_cvss(value: str) -> float | None:
    """Accepte « 7.5 », « 7,5 » ou « 7.5 (AV:N/AC:L/…) »."""
    match = NUMBER_RE.search(value or "")
    if not match:
        return None
    score = float(match.group().replace(",", "."))
    return score if 0 <= score <= 10 else None


@register
class MappedCsvAdapter(ScannerAdapter):
    name = "mapped_csv"
    label = "CSV mappé (correspondance de colonnes YAML)"
    detect_order = 90

    def __init__(self, mapping: ColumnMapping | dict | str | Path | None = None,
                 **options: object) -> None:
        super().__init__(**options)
        if mapping is not None and not isinstance(mapping, ColumnMapping):
            mapping = load_mapping(mapping)
        self.mapping: ColumnMapping | None = mapping

    @classmethod
    def find_mapping(cls, df: pd.DataFrame) -> ColumnMapping | None:
        return next((m for m in available_mappings().values() if m.matches(df)), None)

    @classmethod
    def detect(cls, df: pd.DataFrame) -> bool:
        return cls.find_mapping(df) is not None

    def parse(self, df: pd.DataFrame) -> list[Detection]:
        mapping = self.mapping or self.find_mapping(df)
        if mapping is None:
            raise ValueError(t("mapped.no_mapping"))
        cols, opts = mapping.columns, mapping.options
        missing = [c for c in mapping.used_columns() if c not in df.columns]
        required_missing = [c for c in (cols.host, cols.title) if c not in df.columns]
        if required_missing:
            raise ValueError(t("warn.missing_required", cols=", ".join(required_missing)))
        if missing:
            self.warn(t("warn.missing_optional", cols=", ".join(missing)))
        if not cols.date or cols.date not in df.columns:
            self.warn(t("mapped.no_date"))
        if not cols.cvss or cols.cvss not in df.columns:
            self.warn(t("mapped.no_cvss"))

        def get(row: dict, column: str | None) -> str:
            return str(row.get(column) or "").strip() if column else ""

        now = datetime.now(UTC)
        excluded = {s.lower() for s in opts.exclude_severities}
        default_scan = f"{mapping.name}:{self.source_name or 'import'}"
        detections: list[Detection] = []
        seen: set[str] = set()
        for index, row in enumerate(df.to_dict(orient="records"), start=2):
            host = get(row, cols.host)
            if not host:
                self.skip("no_host")
                continue
            severity = get(row, cols.severity)
            severity = opts.severity_map.get(severity, severity)
            if severity.lower() in excluded:
                self.skip("excluded")
                continue
            raw_date = get(row, cols.date)
            try:
                scan_date = parse_date(raw_date, opts) if raw_date else now
            except (ValueError, OverflowError):
                self.skip("bad_date")
                self.warn(t("warn.bad_date", line=index, value=raw_date))
                continue
            title = get(row, cols.title) or get(row, cols.finding_id) or "?"
            cves = extract_cves(get(row, cols.cve))
            if not cves and opts.cve_from_title:
                cves = extract_cves(title)
            raw_port = get(row, cols.port)
            port = int(raw_port) if raw_port.isdigit() else None
            scan_id = get(row, cols.scan_id) or default_scan
            finding_id = get(row, cols.finding_id)
            detection_id = get(row, cols.detection_id) or stable_id(
                scan_id, host, raw_port, finding_id or title, ",".join(cves))
            if detection_id in seen:
                self.skip("duplicate")
                continue
            seen.add(detection_id)
            try:
                detections.append(Detection(
                    scanner=mapping.name, scan_id=scan_id, detection_id=detection_id,
                    host=host, hostname=get(row, cols.hostname), port=port,
                    protocol=get(row, cols.protocol) or None, title=title,
                    scanner_finding_id=finding_id, scanner_severity=severity,
                    cvss_score=parse_cvss(get(row, cols.cvss)), scan_date=scan_date,
                    solution=get(row, cols.solution), cves=cves,
                    scan_name=mapping.display, source_file=self.source_name,
                ))
            except ValueError as exc:
                self.skip("invalid")
                self.warn(t("warn.invalid_row", line=index, error=str(exc).splitlines()[0]))
        return detections

    # --- intégration à l'interface (appelée par l'écran Importer) ------------------
    @classmethod
    def streamlit_options(cls, file_key: str, df: pd.DataFrame) -> dict | None:
        import streamlit as st  # dépendance de l'interface uniquement

        mappings = available_mappings()
        names = list(mappings)
        choice = st.selectbox(t("ui.import.mapping_label"), ["", *names],
                              format_func=lambda n: mappings[n].display if n else "—",
                              key=f"mapping:{file_key}")
        # le YAML déposé est gardé en session : la zone de dépôt, elle, est vidée
        # par Streamlit quand on change d'écran
        widget_key, saved_key = f"mapping-file:{file_key}", f"mapping-yaml:{file_key}"

        def remember() -> None:
            uploaded = st.session_state.get(widget_key)
            if uploaded is None:
                st.session_state.pop(saved_key, None)
            else:
                st.session_state[saved_key] = (uploaded.name, uploaded.getvalue())

        uploaded = st.file_uploader(t("ui.import.mapping_upload"), type=["yaml", "yml"],
                                    key=widget_key, on_change=remember)
        saved = st.session_state.get(saved_key)
        if saved is not None:
            if uploaded is None:
                st.caption(t("ui.import.mapping_loaded", name=saved[0]))
            try:
                return {"mapping": load_mapping(saved[1])}
            except Exception as exc:
                st.error(t("ui.import.mapping_invalid", error=exc))
                return None
        if choice:
            return {"mapping": mappings[choice]}
        st.info(t("ui.import.mapping_none") if not names else t("ui.import.mapping_choose"))
        return None
