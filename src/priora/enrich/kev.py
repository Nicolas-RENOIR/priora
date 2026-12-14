"""Catalogue CISA Known Exploited Vulnerabilities (KEV)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path


@dataclass(frozen=True)
class KevEntry:
    cve: str
    date_added: date | None
    ransomware: bool  # knownRansomwareCampaignUse == "Known"


@dataclass
class KevCatalog:
    entries: dict[str, KevEntry]
    version: str = ""
    released: date | None = None

    def __contains__(self, cve: object) -> bool:
        return cve in self.entries

    def get(self, cve: str) -> KevEntry | None:
        return self.entries.get(cve)

    def __len__(self) -> int:
        return len(self.entries)


def _date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def parse_kev(data: dict) -> KevCatalog:
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("format KEV inattendu : clé 'vulnerabilities' absente")
    entries: dict[str, KevEntry] = {}
    for item in vulns:
        cve = str(item.get("cveID", "")).strip().upper()
        if not cve:
            continue
        entries[cve] = KevEntry(
            cve=cve,
            date_added=_date(item.get("dateAdded")),
            ransomware=str(item.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
        )
    released = None
    if data.get("dateReleased"):
        try:
            released = datetime.fromisoformat(
                str(data["dateReleased"]).replace("Z", "+00:00")).date()
        except ValueError:
            released = _date(str(data["dateReleased"]))
    return KevCatalog(entries=entries, version=str(data.get("catalogVersion", "")),
                      released=released)


def load_kev(path: Path) -> KevCatalog:
    with path.open(encoding="utf-8") as fh:
        return parse_kev(json.load(fh))
