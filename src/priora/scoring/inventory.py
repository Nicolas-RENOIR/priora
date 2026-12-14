"""Inventaire des hôtes : CSV ``host, role, criticality`` (1 à 3)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from priora.adapters.base import CsvReadError, read_csv_export
from priora.texts import t

ALIASES = {
    "host": ("host", "ip", "hôte", "hote", "adresse", "address"),
    "role": ("role", "rôle", "fonction", "description"),
    "criticality": ("criticality", "criticité", "criticite", "crit"),
}


@dataclass(frozen=True)
class InventoryEntry:
    host: str
    role: str
    criticality: int


@dataclass
class Inventory:
    entries: dict[str, InventoryEntry] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    source_name: str = ""

    def get(self, host: str) -> InventoryEntry | None:
        return self.entries.get(host)

    def criticality(self, host: str, default: int) -> int:
        entry = self.entries.get(host)
        return entry.criticality if entry else default

    def role(self, host: str) -> str:
        entry = self.entries.get(host)
        return entry.role if entry else ""

    def __len__(self) -> int:
        return len(self.entries)


def normalize_host(value: str) -> str:
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.lower()


def load_inventory(source: str | Path | bytes | BinaryIO, source_name: str = "") -> Inventory:
    inventory = Inventory(source_name=source_name or (
        Path(source).name if isinstance(source, (str, Path)) else "inventaire.csv"))
    try:
        df, warnings = read_csv_export(source)
    except CsvReadError as exc:
        inventory.warnings.append(str(exc))
        return inventory
    inventory.warnings.extend(warnings)
    lower = {c.lower().strip(): c for c in df.columns}
    columns = {}
    for target, aliases in ALIASES.items():
        columns[target] = next((lower[a] for a in aliases if a in lower), None)
    if columns["host"] is None or columns["criticality"] is None:
        inventory.warnings.append(t("inventory.missing_columns", columns=", ".join(df.columns)))
        return inventory
    for index, row in enumerate(df.to_dict(orient="records"), start=2):
        host = normalize_host(str(row[columns["host"]]))
        if not host:
            continue
        raw = str(row[columns["criticality"]]).strip()
        try:
            crit = int(float(raw))
            if not 1 <= crit <= 3:
                raise ValueError
        except ValueError:
            inventory.warnings.append(t("inventory.bad_criticality", line=index, value=raw))
            continue
        role = str(row[columns["role"]]).strip() if columns["role"] else ""
        inventory.entries[host] = InventoryEntry(host=host, role=role, criticality=crit)
    return inventory
