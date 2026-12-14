"""Interface commune des adaptateurs et lecture robuste des exports CSV."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime, time
from pathlib import Path
from typing import Any, BinaryIO, ClassVar

import pandas as pd
from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, iterparse

from priora.models import Detection
from priora.texts import t

CsvSource = str | Path | bytes | BinaryIO


class CsvReadError(ValueError):
    """Le fichier n'a pas pu être lu (CSV ou XML illisible)."""


#: lecteurs d'exports XML, indexés par l'élément racine (ex. ``NessusClientData_v2``)
XmlReader = Callable[[bytes], pd.DataFrame]
XML_READERS: dict[str, XmlReader] = {}
_XML_ROOT = re.compile(rb"<(?![?!])([A-Za-z_][\w.:-]*)")


def xml_reader(root: str) -> Callable[[XmlReader], XmlReader]:
    """Décorateur : déclare un lecteur pour les exports XML dont la racine est ``root``.

    Le lecteur reçoit les octets du fichier et renvoie un DataFrame de chaînes :
    la suite (détection du format, aperçu, adaptateur) est la même que pour un CSV.
    """
    def decorate(func: XmlReader) -> XmlReader:
        XML_READERS[root] = func
        return func
    return decorate


def iterparse_safe(raw: bytes, *, allow_dtd: bool = False) -> Iterator[tuple[str, Any]]:
    """Parcours en flux d'un XML non fiable (événements ``start`` et ``end``).

    defusedxml refuse toujours les entités et les références externes ;
    ``allow_dtd`` tolère seulement une déclaration ``<!DOCTYPE … SYSTEM "…">``
    (jamais téléchargée), que certains scanners écrivent en tête de leurs exports.
    """
    try:
        yield from iterparse(io.BytesIO(raw), events=("start", "end"),
                             forbid_dtd=not allow_dtd)
    except DefusedXmlException as exc:
        raise CsvReadError(t("warn.xml_forbidden")) from exc
    except ParseError as exc:
        raise CsvReadError(t("warn.xml_unreadable", error=str(exc))) from exc


def read_bytes(source: CsvSource) -> bytes:
    if isinstance(source, (str, Path)):
        return Path(source).read_bytes()
    if isinstance(source, bytes):
        return source
    return source.read()


def xml_root(raw: bytes) -> str | None:
    """Nom de l'élément racine si le contenu ressemble à du XML, sinon ``None``."""
    head = raw[:65536].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not head.startswith(b"<"):
        return None
    # saute la déclaration <?xml?>, les commentaires et le DOCTYPE
    match = _XML_ROOT.search(re.sub(rb"<!--.*?-->", b"", head, flags=re.S))
    return match.group(1).decode("ascii", "replace") if match else ""


def _read(raw: bytes, encoding: str, sep: str, skip: int = 0) -> pd.DataFrame:
    return pd.read_csv(
        io.BytesIO(raw),
        sep=sep,
        skiprows=skip,
        dtype=str,
        keep_default_na=False,  # une cellule vide reste "" : pas de NaN surprise
        na_filter=False,
        encoding=encoding,
        engine="c",  # gère les champs entre guillemets et les retours à la ligne
        skip_blank_lines=True,
    )


def _preamble_lines(text: str, sep: str) -> int:
    """Lignes de présentation à sauter avant la vraie ligne d'en-tête.

    Certains rapports (Qualys…) commencent par un bloc titre / société / date,
    plus étroit que le tableau. La ligne d'en-tête est alors la première ligne
    aussi large que le tableau. Un CSV ordinaire renvoie 0.
    """
    reader = csv.reader(io.StringIO(text[:262144]), delimiter=sep)
    records: list[tuple[list[str], int]] = []  # (cellules, numéro de sa dernière ligne)
    try:
        for record in reader:
            records.append((record if any(c.strip() for c in record) else [], reader.line_num))
            if len(records) >= 100:
                break
    except csv.Error:
        return 0
    widths = [len(cells) for cells, _ in records if cells]
    if len(widths) < 2 or widths[0] == max(widths):
        return 0
    index = next(i for i, (cells, _) in enumerate(records) if len(cells) == max(widths))
    if not all(c.strip() for c in records[index][0]):  # une ligne d'en-tête nomme tout
        return 0
    return records[index - 1][1]


def read_csv_export(source: CsvSource) -> tuple[pd.DataFrame, list[str]]:
    """Lit un export CSV de scanner en DataFrame de chaînes.

    * UTF-8 avec ou sans BOM (``utf-8-sig`` retire le BOM s'il existe) ;
      repli en cp1252 avec avertissement si le fichier n'est pas en UTF-8 ;
    * champs entre guillemets contenant des virgules ou des retours à la ligne ;
    * séparateur ``,`` par défaut, ``;`` détecté automatiquement (exports « Excel FR ») ;
    * bloc de présentation en tête de rapport ignoré (voir :func:`_preamble_lines`).

    Renvoie le DataFrame et la liste des avertissements de lecture.
    """
    warnings: list[str] = []
    raw = read_bytes(source)
    if not raw.strip():
        raise CsvReadError(t("warn.empty_file"))

    encoding = "utf-8-sig"
    try:
        raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        encoding = "cp1252"
        warnings.append(t("warn.not_utf8"))

    text = raw.decode(encoding, errors="replace").lstrip("﻿")
    first_line = text.splitlines()[0]
    sep = ";" if first_line.count(";") > first_line.count(",") else ","
    skip = _preamble_lines(text, sep)
    if skip:
        warnings.append(t("warn.preamble_skipped", n=skip))
    try:
        df = _read(raw, encoding, sep, skip)
    except (pd.errors.ParserError, ValueError) as exc:
        raise CsvReadError(t("warn.csv_unreadable", error=str(exc).strip())) from exc
    df.columns = [str(c).strip() for c in df.columns]
    return df, warnings


def option_date(value: object) -> datetime | None:
    """Date de scan saisie (date, datetime ou texte AAAA-MM-JJ) en datetime UTC."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime.combine(value, time(), UTC)
    return datetime.combine(date.fromisoformat(str(value)), time(), UTC)


def ask_scan_date(file_key: str) -> dict:
    """Champ « Date du scan » de l'écran Importer, pour un export qui n'en a pas."""
    import streamlit as st  # dépendance de l'interface uniquement

    value = st.date_input(t("scan_date.label"), key=f"scan-date:{file_key}",
                          format="DD/MM/YYYY", help=t("scan_date.help"))
    return {"scan_date": value}


def stable_id(*parts: str) -> str:
    """Identifiant déterministe quand le scanner n'en fournit pas."""
    digest = hashlib.sha1("\x1f".join(parts).encode("utf-8")).hexdigest()
    return f"h-{digest[:16]}"


class ScannerAdapter(ABC):
    """Contrat d'un adaptateur de scanner.

    Pour ajouter un scanner : créer un module dans ``priora/adapters/``,
    sous-classer ``ScannerAdapter`` et le décorer avec ``@register``. Partir de
    ``openvas.py`` (CSV simple) ou de ``qualys.py`` (variantes, XML).

    * ``detect(df)`` reconnaît le format d'après les colonnes ;
    * ``parse(df)`` renvoie la liste des :class:`Detection`. Les avertissements
      (colonnes manquantes, lignes ignorées) sont accumulés dans
      ``self.warnings`` et ``self.skipped`` pendant l'appel.
    """

    #: identifiant technique, stocké dans ``Detection.scanner``
    name: ClassVar[str]
    #: libellé affiché dans l'interface
    label: ClassVar[str]
    #: ordre d'essai de la détection automatique (plus petit = essayé d'abord)
    detect_order: ClassVar[int] = 100

    def __init__(self, **options: object) -> None:
        self.options = options
        self.warnings: list[str] = []
        self.skipped: Counter[str] = Counter()
        self.source_name: str = ""

    @classmethod
    @abstractmethod
    def detect(cls, df: pd.DataFrame) -> bool:
        """Vrai si les colonnes de ``df`` correspondent à ce format."""

    @abstractmethod
    def parse(self, df: pd.DataFrame) -> list[Detection]:
        """Convertit l'export en détections du modèle commun."""

    # --- utilitaires communs -------------------------------------------------
    def reset(self, source_name: str = "") -> None:
        self.warnings = []
        self.skipped = Counter()
        self.source_name = source_name

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def skip(self, reason_key: str) -> None:
        self.skipped[reason_key] += 1
