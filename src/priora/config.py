"""Lecture de config/sources.yaml."""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from priora.paths import config_dir, resolve


class FeedSource(BaseModel):
    url: str
    page: str = ""  # documentation publique du flux (lien du pied de page)
    cache_file: str
    snapshot: str


class CacheConfig(BaseModel):
    ttl_hours: float = 24
    dir: str | None = None


class NetworkConfig(BaseModel):
    timeout_seconds: float = 30
    offline: bool = False


class NvdConfig(BaseModel):
    enabled: bool = False
    url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class SourcesConfig(BaseModel):
    kev: FeedSource
    epss: FeedSource
    cache: CacheConfig = Field(default_factory=CacheConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    nvd: NvdConfig = Field(default_factory=NvdConfig)

    @property
    def cache_dir(self) -> Path:
        env = os.environ.get("PRIORA_CACHE_DIR")
        if env:
            return Path(env).expanduser()
        if self.cache.dir:
            return resolve(self.cache.dir)
        return Path.home() / ".cache" / "priora"

    @property
    def offline(self) -> bool:
        env = os.environ.get("PRIORA_OFFLINE", "").strip().lower()
        if env in {"1", "true", "yes", "oui"}:
            return True
        if env in {"0", "false", "no", "non"}:
            return False
        return self.network.offline


def load_sources(path: str | Path | None = None) -> SourcesConfig:
    path = Path(path) if path else config_dir() / "sources.yaml"
    with path.open(encoding="utf-8") as fh:
        return SourcesConfig.model_validate(yaml.safe_load(fh) or {})
