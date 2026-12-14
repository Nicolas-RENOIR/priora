"""Modèle commun à tous les scanners.

* :class:`Detection` : une ligne de résultat d'un scanner (une « détection »).
  Une détection peut porter 0, 1 ou près de 90 CVE (correctif cumulatif).
* :class:`Finding` : un couple (détection, CVE), unité d'enrichissement
  (KEV, EPSS). Une détection sans CVE produit un seul Finding avec ``cve=None``
  afin de rester priorisable d'après son CVSS et la sévérité du scanner.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, date, datetime
from enum import IntEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from priora.texts import t

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def extract_cves(text: str | None) -> list[str]:
    """Extrait les identifiants CVE d'un texte, sans doublon, dans l'ordre."""
    if not text:
        return []
    seen: dict[str, None] = {}
    for match in CVE_RE.findall(text):
        seen.setdefault(match.upper(), None)
    return list(seen)


class Priority(IntEnum):
    """Niveaux de priorité, ordonnés : une valeur plus grande est plus urgente."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    URGENT = 4

    @property
    def key(self) -> str:
        return self.name.lower()

    @property
    def label(self) -> str:
        return t(f"priority.{self.key}")

    def bumped(self, levels: int = 1) -> Priority:
        return Priority(min(int(self) + levels, int(Priority.URGENT)))


class Detection(BaseModel):
    """Une détection d'un scanner, ramenée au schéma commun."""

    model_config = ConfigDict(extra="forbid")

    scanner: str
    scan_id: str
    detection_id: str = Field(description="Identifiant unique de la ligne chez le scanner")
    host: str = Field(description="Adresse IP (ou identifiant d'hôte)")
    hostname: str = ""
    port: int | None = None
    protocol: str | None = None
    title: str
    scanner_finding_id: str = Field("", description="OID OpenVAS, QID Qualys, plugin Nessus…")
    scanner_severity: str = ""
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    scan_date: datetime
    solution: str = ""
    cves: list[str] = Field(default_factory=list)
    # Métadonnées facultatives, utiles à l'affichage et à la traçabilité.
    scan_name: str = ""
    source_file: str = ""

    @field_validator("host")
    @classmethod
    def _normalize_host(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("host vide")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value.lower()

    @field_validator("cves")
    @classmethod
    def _normalize_cves(cls, value: list[str]) -> list[str]:
        out: dict[str, None] = {}
        for item in value:
            for cve in extract_cves(item):
                out.setdefault(cve, None)
        return list(out)

    @field_validator("scan_date")
    @classmethod
    def _aware_date(cls, value: datetime) -> datetime:
        # Une date sans fuseau est interprétée en UTC.
        return value if value.tzinfo else value.replace(tzinfo=UTC)

    @field_validator("protocol")
    @classmethod
    def _normalize_protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        return value or None

    @property
    def uid(self) -> str:
        """Identifiant global : un même Result ID importé deux fois est dédoublonné."""
        return f"{self.scanner}:{self.detection_id}"

    def to_findings(self) -> list[Finding]:
        if not self.cves:
            return [Finding.from_detection(self, None)]
        return [Finding.from_detection(self, cve) for cve in self.cves]


class Finding(BaseModel):
    """Un couple (détection, CVE), enrichi par KEV et EPSS."""

    model_config = ConfigDict(extra="forbid")

    detection_uid: str
    scanner: str
    scan_id: str
    host: str
    cve: str | None = None
    cvss_score: float | None = None
    scanner_severity: str = ""
    # Enrichissement
    in_kev: bool = False
    kev_date_added: date | None = None
    kev_ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None

    @classmethod
    def from_detection(cls, detection: Detection, cve: str | None) -> Finding:
        return cls(
            detection_uid=detection.uid,
            scanner=detection.scanner,
            scan_id=detection.scan_id,
            host=detection.host,
            cve=cve,
            cvss_score=detection.cvss_score,
            scanner_severity=detection.scanner_severity,
        )


class ImportResult(BaseModel):
    """Résultat de l'import d'un fichier : détections et avertissements."""

    source_name: str
    adapter: str | None = None
    rows_read: int = 0
    detections: list[Detection] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    skipped: dict[str, int] = Field(default_factory=dict)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None
