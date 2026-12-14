"""Accès aux textes de l'interface.

Tous les textes visibles (interface, rapport, avertissements, raisons de
priorité) sont centralisés dans ``texts_fr.yaml``. Le code n'utilise que des
clés : ``t("import.title")`` ou ``t("warn.missing_columns", cols="CVEs")``.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_TEXTS_FILE = Path(__file__).with_name("texts_fr.yaml")


@lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    with _TEXTS_FILE.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _lookup(key: str) -> Any:
    node: Any = _load()
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(key)
        node = node[part]
    return node


def has(key: str) -> bool:
    try:
        _lookup(key)
    except KeyError:
        return False
    return True


def t(key: str, **kwargs: Any) -> str:
    """Renvoie le texte associé à ``key``, formaté avec ``kwargs``.

    Une clé inconnue renvoie la clé elle-même entre crochets, pour qu'un oubli
    soit visible sans faire planter l'interface (les tests vérifient les clés).
    """
    try:
        value = _lookup(key)
    except KeyError:
        return f"[{key}]"
    if not isinstance(value, str):
        return f"[{key}]"
    return value.format(**kwargs) if kwargs else value

