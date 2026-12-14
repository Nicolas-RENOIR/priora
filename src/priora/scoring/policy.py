"""Politique de priorisation (config/policy.yaml)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator

from priora.models import Priority
from priora.paths import config_dir


class UrgentRule(BaseModel):
    in_kev: bool = True


class ThresholdRule(BaseModel):
    cvss_min: float = Field(7.0, ge=0, le=10)
    epss_min: float = Field(0.1, ge=0, le=1)
    no_cve_severities: list[str] = Field(default_factory=list)

    @field_validator("no_cve_severities")
    @classmethod
    def _lower(cls, value: list[str]) -> list[str]:
        return [v.strip().lower() for v in value if v.strip()]


class Rules(BaseModel):
    urgent: UrgentRule = Field(default_factory=UrgentRule)
    high: ThresholdRule = Field(
        default_factory=lambda: ThresholdRule(cvss_min=7.0, epss_min=0.1,
                                              no_cve_severities=["high", "critical"]))
    medium: ThresholdRule = Field(
        default_factory=lambda: ThresholdRule(cvss_min=7.0, epss_min=0.05,
                                              no_cve_severities=["medium"]))


class CriticalityConfig(BaseModel):
    default: int = Field(2, ge=1, le=3)
    bump_at: int = Field(3, ge=1, le=4)  # 4 = jamais
    bump_levels: int = Field(1, ge=0, le=3)


class PerPriority(BaseModel):
    urgent: float
    high: float
    medium: float
    low: float

    def of(self, priority: Priority) -> float:
        return float(getattr(self, priority.key))


class ScopeConfig(BaseModel):
    latest_scan_only: bool = True


class Policy(BaseModel):
    rules: Rules = Field(default_factory=Rules)
    criticality: CriticalityConfig = Field(default_factory=CriticalityConfig)
    deadlines_days: PerPriority = Field(
        default_factory=lambda: PerPriority(urgent=7, high=30, medium=90, low=180))
    reference_date: date | None = None
    host_score_weights: PerPriority = Field(
        default_factory=lambda: PerPriority(urgent=25, high=6, medium=2, low=1))
    scope: ScopeConfig = Field(default_factory=ScopeConfig)

    def deadline(self, priority: Priority) -> int:
        return int(self.deadlines_days.of(priority))

    def to_yaml(self) -> str:
        data = self.model_dump(mode="json")
        return yaml.safe_dump(data, allow_unicode=True, sort_keys=False)


def default_policy_path() -> Path:
    return config_dir() / "policy.yaml"


def load_policy(path: str | Path | None = None) -> Policy:
    path = Path(path) if path else default_policy_path()
    if not path.is_file():
        return Policy()
    with path.open(encoding="utf-8") as fh:
        return Policy.model_validate(yaml.safe_load(fh) or {})


def save_policy(policy: Policy, path: str | Path | None = None) -> Path:
    path = Path(path) if path else default_policy_path()
    header = "# Politique Priora (enregistrée depuis l'interface)\n"
    path.write_text(header + policy.to_yaml(), encoding="utf-8")
    return path
