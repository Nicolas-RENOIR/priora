"""Emplacements des fichiers : configuration, données embarquées, cache."""

from __future__ import annotations

import os
from pathlib import Path


def project_home() -> Path:
    """Racine contenant ``config/`` et ``data/``.

    Ordre : variable ``PRIORA_HOME``, dossier courant, puis parents du paquet
    (installation en mode développement ou depuis les sources).
    """
    env = os.environ.get("PRIORA_HOME")
    if env:
        return Path(env).expanduser().resolve()
    candidates = [Path.cwd(), *Path(__file__).resolve().parents]
    for candidate in candidates:
        if (candidate / "config" / "sources.yaml").is_file():
            return candidate
    return Path.cwd()


def config_dir() -> Path:
    return project_home() / "config"


def data_dir() -> Path:
    return project_home() / "data"


def samples_dir() -> Path:
    return data_dir() / "samples"


def resolve(path: str | Path) -> Path:
    """Chemin relatif à la racine du projet, ou absolu tel quel."""
    path = Path(path).expanduser()
    return path if path.is_absolute() else project_home() / path
