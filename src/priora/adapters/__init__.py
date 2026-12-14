"""Registre des adaptateurs de scanners.

Les modules de ce paquet sont découverts automatiquement : ajouter un fichier
contenant une classe décorée par ``@register`` suffit, sans modifier le reste
du code. Les paquets externes peuvent aussi déclarer un point d'entrée
``priora.adapters`` dans leur ``pyproject.toml``.
"""

from __future__ import annotations

import importlib
import pkgutil
from importlib.metadata import entry_points
from pathlib import Path

import pandas as pd

from priora.adapters.base import (
    XML_READERS,
    CsvReadError,
    CsvSource,
    ScannerAdapter,
    read_bytes,
    read_csv_export,
    xml_root,
)
from priora.models import ImportResult
from priora.texts import t

_REGISTRY: dict[str, type[ScannerAdapter]] = {}
_DISCOVERED = False


def register(cls: type[ScannerAdapter]) -> type[ScannerAdapter]:
    """Décorateur : enregistre un adaptateur sous ``cls.name``."""
    _REGISTRY[cls.name] = cls
    return cls


def _discover() -> None:
    global _DISCOVERED
    if _DISCOVERED:
        return
    _DISCOVERED = True
    for module in pkgutil.iter_modules(__path__):
        if module.name != "base":
            importlib.import_module(f"{__name__}.{module.name}")
    for ep in entry_points(group="priora.adapters"):
        register(ep.load())


def available_adapters() -> dict[str, type[ScannerAdapter]]:
    _discover()
    return dict(sorted(_REGISTRY.items(), key=lambda kv: (kv[1].detect_order, kv[0])))


def get_adapter(name: str) -> type[ScannerAdapter]:
    adapters = available_adapters()
    if name not in adapters:
        raise KeyError(name)
    return adapters[name]


def detect_format(df: pd.DataFrame) -> str | None:
    """Renvoie le nom du premier adaptateur qui reconnaît les colonnes."""
    for name, cls in available_adapters().items():
        try:
            if cls.detect(df):
                return name
        except Exception:  # un adaptateur défaillant ne bloque pas les autres
            continue
    return None


def read_export(source: CsvSource) -> tuple[pd.DataFrame, list[str]]:
    """Lit un export : XML reconnu par un lecteur déclaré (ex. ``.nessus``), sinon CSV."""
    raw = read_bytes(source)
    root = xml_root(raw)
    if root is None:
        return read_csv_export(raw)
    _discover()
    if root not in XML_READERS:
        raise CsvReadError(t("warn.xml_unknown", root=root or "?"))
    return XML_READERS[root](raw), []


def import_dataframe(
    df: pd.DataFrame,
    source_name: str,
    adapter: str | ScannerAdapter | None = None,
    **options: object,
) -> ImportResult:
    """Normalise un DataFrame déjà lu ; ``adapter=None`` = détection automatique."""
    result = ImportResult(source_name=source_name, rows_read=len(df))
    if isinstance(adapter, ScannerAdapter):
        instance = adapter
    else:
        name = adapter or detect_format(df)
        if name is None:
            result.error = t("warn.unknown_format", columns=", ".join(list(df.columns)[:12]))
            return result
        instance = get_adapter(name)(**options)
    instance.reset(source_name)
    result.adapter = instance.name
    try:
        result.detections = instance.parse(df)
    except (KeyError, ValueError) as exc:
        result.error = t("warn.parse_failed", adapter=instance.label, error=str(exc))
        return result
    result.warnings.extend(instance.warnings)
    result.skipped = dict(instance.skipped)
    if not result.detections:
        result.warnings.append(t("warn.no_detection"))
    return result


def import_file(
    source: CsvSource,
    source_name: str | None = None,
    adapter: str | ScannerAdapter | None = None,
    **options: object,
) -> ImportResult:
    """Lit puis normalise un export CSV ou XML (chemin, octets ou fichier ouvert)."""
    if source_name is None:
        source_name = Path(source).name if isinstance(source, (str, Path)) else "upload.csv"
    try:
        df, read_warnings = read_export(source)
    except CsvReadError as exc:
        return ImportResult(source_name=source_name, error=str(exc))
    result = import_dataframe(df, source_name, adapter, **options)
    result.warnings = read_warnings + result.warnings
    return result


__all__ = [
    "ScannerAdapter",
    "available_adapters",
    "detect_format",
    "get_adapter",
    "import_dataframe",
    "import_file",
    "read_csv_export",
    "read_export",
    "register",
]
