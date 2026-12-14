"""Scores EPSS publiés quotidiennement par FIRST (https://www.first.org/epss/)."""

from __future__ import annotations

import gzip
import io
from contextlib import suppress
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import pandas as pd


@dataclass(frozen=True)
class EpssScore:
    epss: float
    percentile: float


@dataclass
class EpssScores:
    scores: dict[str, EpssScore]
    model_version: str = ""
    score_date: date | None = None

    def get(self, cve: str) -> EpssScore | None:
        return self.scores.get(cve)

    def __len__(self) -> int:
        return len(self.scores)


def _parse_header(line: str) -> tuple[str, date | None]:
    """``#model_version:v2025.03.14,score_date:2025-12-08T12:00:19Z``"""
    meta = {}
    for part in line.lstrip("#").strip().split(","):
        if ":" in part:
            key, value = part.split(":", 1)
            meta[key.strip()] = value.strip()
    score_date = None
    if meta.get("score_date"):
        with suppress(ValueError):
            score_date = date.fromisoformat(meta["score_date"][:10])
    return meta.get("model_version", ""), score_date


def parse_epss(raw: bytes) -> EpssScores:
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8-sig")
    model_version, score_date = "", None
    if text.startswith("#"):
        first, _, text = text.partition("\n")
        model_version, score_date = _parse_header(first)
    df = pd.read_csv(io.StringIO(text), dtype={"cve": str, "epss": float, "percentile": float})
    if not {"cve", "epss", "percentile"}.issubset(df.columns):
        raise ValueError("format EPSS inattendu : colonnes cve, epss, percentile attendues")
    scores = {
        cve.upper(): EpssScore(float(e), float(p))
        for cve, e, p in zip(df["cve"], df["epss"], df["percentile"], strict=True)
    }
    if not scores:
        raise ValueError("fichier EPSS vide")
    return EpssScores(scores=scores, model_version=model_version, score_date=score_date)


def load_epss(path: Path) -> EpssScores:
    return parse_epss(path.read_bytes())


def write_epss(scores: EpssScores, path: Path) -> None:
    """Écrit un fichier au format FIRST (utilisé pour l'extrait embarqué)."""
    header = (
        f"#model_version:{scores.model_version},"
        f"score_date:{scores.score_date.isoformat() if scores.score_date else ''}T00:00:00Z\n"
    )
    body = "cve,epss,percentile\n" + "".join(
        f"{cve},{s.epss:.5f},{s.percentile:.5f}\n" for cve, s in sorted(scores.scores.items())
    )
    # mtime=0 : fichier reproductible (pas d'horodatage dans l'en-tête gzip)
    with path.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as fh:
        fh.write((header + body).encode("utf-8"))
