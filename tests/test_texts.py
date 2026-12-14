"""Tous les textes référencés par le code existent dans texts_fr.yaml."""

from __future__ import annotations

import re
from pathlib import Path

from priora.models import Priority
from priora.texts import has, t

SRC = Path(__file__).resolve().parents[1] / "src" / "priora"
STATIC_KEY = re.compile(r"""\bt\(\s*["']([a-z_][\w.]*)["']""")


def test_every_static_text_key_exists():
    # texts.py est exclu : sa docstring contient des clés d'exemple
    sources = [p for p in SRC.rglob("*.py") if p.name != "texts.py"] + list(SRC.rglob("*.j2"))
    missing = [f"{path.name}: {key}" for path in sources
               for key in STATIC_KEY.findall(path.read_text(encoding="utf-8")) if not has(key)]
    assert not missing, missing


def test_dynamic_text_families_exist():
    from priora.pipeline import DETECTION_COLUMNS, FINDING_COLUMNS, HOST_COLUMNS
    from priora.scoring.compare import STATUSES

    for p in Priority:
        assert has(f"priority.{p.key}")
    for col in set(FINDING_COLUMNS + DETECTION_COLUMNS + HOST_COLUMNS) - {"priority_level",
                                                                          "base_level", "max_level",
                                                                          "fingerprint", "uids"}:
        assert has(f"col.{col}"), col
    for status in STATUSES:
        assert has(f"compare.status.{status}")
    for reason in ("log", "no_host", "bad_date", "duplicate", "invalid", "excluded",
                   "info", "fixed", "empty", "info_gathered",
                   "false_positive"):
        assert has(f"skip_reason.{reason}")
    for name in ("kev", "epss"):
        assert has(f"feeds.name.{name}")
    for origin in ("download", "cache", "stale_cache", "snapshot"):
        assert has(f"feeds.origin.{origin}")


def test_unknown_key_is_visible_not_fatal():
    assert t("does.not.exist") == "[does.not.exist]"
