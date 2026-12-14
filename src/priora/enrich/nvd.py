"""Complément CVSS via l'API NVD — FACULTATIF, désactivé par défaut.

Utilisé seulement si ``nvd.enabled: true`` dans config/sources.yaml ET si le
scanner n'a pas fourni de score CVSS. Seul l'identifiant CVE est envoyé (jamais
d'hôte ni de résultat de scan). Les réponses sont mises en cache localement.
Sans clé d'API, le NVD limite à 5 requêtes par 30 secondes : prévoir du temps.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path

from priora.enrich.feeds import http_get


class NvdClient:
    def __init__(
        self,
        url: str,
        cache_dir: Path,
        timeout: float = 30,
        fetch: Callable[[str, float], bytes] | None = None,
        min_interval: float | None = None,
    ) -> None:
        self.url = url
        self.timeout = timeout
        self.cache_file = cache_dir / "nvd_cvss.json"
        self.api_key = os.environ.get("NVD_API_KEY", "")
        headers = {"apiKey": self.api_key} if self.api_key else None
        self.fetch = fetch or (lambda url, timeout: http_get(url, timeout, headers))
        self.min_interval = min_interval if min_interval is not None else (
            0.7 if self.api_key else 6.5)
        self._last = 0.0
        self._cache: dict[str, float | None] = {}
        if self.cache_file.is_file():
            try:
                self._cache = json.loads(self.cache_file.read_text(encoding="utf-8"))
            except ValueError:
                self._cache = {}

    def _save(self) -> None:
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.cache_file.write_text(json.dumps(self._cache, indent=0), encoding="utf-8")

    @staticmethod
    def _extract(payload: dict) -> float | None:
        for vuln in payload.get("vulnerabilities", []):
            metrics = vuln.get("cve", {}).get("metrics", {})
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                for metric in metrics.get(key, []):
                    score = metric.get("cvssData", {}).get("baseScore")
                    if score is not None:
                        return float(score)
        return None

    def cvss(self, cve: str) -> float | None:
        if cve in self._cache:
            return self._cache[cve]
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        query = urllib.parse.urlencode({"cveId": cve})
        try:
            raw = self.fetch(f"{self.url}?{query}", self.timeout)
            score = self._extract(json.loads(raw))
        except Exception:
            return None  # pas de cache pour une erreur réseau : on réessaiera
        finally:
            self._last = time.monotonic()
        self._cache[cve] = score
        self._save()
        return score
