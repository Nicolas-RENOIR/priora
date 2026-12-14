"""Téléchargement et cache local des flux publics (KEV, EPSS).

Ordre de résolution d'un flux :

1. cache local encore valide (âge < ``cache.ttl_hours``) ;
2. téléchargement (sauf mode hors ligne), écrit atomiquement dans le cache ;
3. cache périmé (si le téléchargement échoue) ;
4. snapshot embarqué dans ``data/snapshots/``.

Seule une requête GET vers l'URL publique configurée est émise : aucune
donnée issue des scans n'est transmise.
"""

from __future__ import annotations

import os
import tempfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from priora import __version__
from priora.config import FeedSource, SourcesConfig
from priora.paths import resolve
from priora.texts import t

Origin = Literal["download", "cache", "stale_cache", "snapshot"]
USER_AGENT = f"Priora/{__version__} (+open-source vulnerability triage tool)"


@dataclass
class FeedStatus:
    """État d'un flux chargé : provenance et âge des données."""

    name: str
    origin: Origin
    path: Path
    data_date: date | None = None
    records: int = 0
    error: str | None = None
    version: str = ""

    def age_days(self, today: date | None = None) -> int | None:
        if self.data_date is None:
            return None
        return ((today or datetime.now(UTC).date()) - self.data_date).days

    def describe(self) -> str:
        age = self.age_days()
        when = t("feeds.age_unknown") if age is None else t("feeds.age_days", days=age)
        return t(
            "feeds.status_line",
            name=t(f"feeds.name.{self.name}"),
            date=self.data_date.isoformat() if self.data_date else "?",
            age=when,
            origin=t(f"feeds.origin.{self.origin}"),
            records=self.records,
        )


def http_get(url: str, timeout: float, headers: dict[str, str] | None = None) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    # l'URL vient de config/sources.yaml (flux publics uniquement)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


class FeedCache:
    """Résout un flux en fichier local selon l'ordre décrit plus haut."""

    def __init__(
        self,
        sources: SourcesConfig,
        fetch: Callable[[str, float], bytes] = http_get,
    ) -> None:
        self.sources = sources
        self.fetch = fetch

    def cache_path(self, feed: FeedSource) -> Path:
        return self.sources.cache_dir / feed.cache_file

    def _is_fresh(self, path: Path) -> bool:
        if not path.is_file():
            return False
        age_hours = (datetime.now().timestamp() - path.stat().st_mtime) / 3600
        return age_hours < self.sources.cache.ttl_hours

    def download(self, name: str, feed: FeedSource, validate: Callable[[Path], object]) -> Path:
        """Télécharge ``feed`` dans le cache ; ``validate`` lève si le contenu est invalide."""
        payload = self.fetch(feed.url, self.sources.network.timeout_seconds)
        target = self.cache_path(feed)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{name}-", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            validate(tmp)  # ne remplace jamais un bon cache par un fichier corrompu
            tmp.replace(target)
        finally:
            tmp.unlink(missing_ok=True)
        return target

    def resolve(
        self,
        name: str,
        feed: FeedSource,
        validate: Callable[[Path], object],
        force_download: bool = False,
    ) -> tuple[Path, Origin, str | None]:
        cached = self.cache_path(feed)
        if not force_download and self._is_fresh(cached):
            return cached, "cache", None
        error: str | None = None
        if self.sources.offline:
            error = t("feeds.offline") if force_download else None
        else:
            try:
                return self.download(name, feed, validate), "download", None
            except Exception as exc:  # réseau, HTTP, contenu invalide…
                error = t("feeds.download_failed", error=f"{type(exc).__name__}: {exc}")
        if cached.is_file():
            return cached, "stale_cache", error
        return resolve(feed.snapshot), "snapshot", error

