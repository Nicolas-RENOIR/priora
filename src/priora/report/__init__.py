"""Registre des formats de rapport.

Ajouter un format = créer un module dans ``priora/report/`` contenant une
sous-classe de :class:`ReportFormat` décorée par ``@register_report`` (ou
déclarer un point d'entrée ``priora.reports``). Rien d'autre à modifier :
la CLI et l'interface listent les formats enregistrés.
"""

from __future__ import annotations

import importlib
import pkgutil
from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from priora.pipeline import Analysis

_REPORTS: dict[str, type[ReportFormat]] = {}
_DISCOVERED = False


class ReportFormat(ABC):
    name: ClassVar[str]
    label: ClassVar[str]
    extension: ClassVar[str]
    media_type: ClassVar[str]

    @abstractmethod
    def render(self, analysis: Analysis, **options: object) -> bytes:
        """Produit le contenu du rapport."""


def register_report(cls: type[ReportFormat]) -> type[ReportFormat]:
    _REPORTS[cls.name] = cls
    return cls


def available_reports() -> dict[str, type[ReportFormat]]:
    global _DISCOVERED
    if not _DISCOVERED:
        _DISCOVERED = True
        for module in pkgutil.iter_modules(__path__):
            importlib.import_module(f"{__name__}.{module.name}")
        for ep in entry_points(group="priora.reports"):
            register_report(ep.load())
    return dict(_REPORTS)


def get_report(name: str) -> ReportFormat:
    return available_reports()[name]()


__all__ = ["ReportFormat", "available_reports", "get_report", "register_report"]
