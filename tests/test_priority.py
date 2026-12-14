"""Règle de priorité : un test par niveau et par cas limite."""

from __future__ import annotations

import pytest

from priora.models import Finding, Priority
from priora.scoring.engine import classify, fmt_epss, severity_from_cvss
from priora.scoring.policy import Policy, load_policy


def f(cve="CVE-2024-0001", cvss=None, epss=None, kev=False, severity="", ransomware=False):
    return Finding(detection_uid="x:1", scanner="x", scan_id="s", host="192.0.2.1", cve=cve,
                   cvss_score=cvss, epss=epss, in_kev=kev, scanner_severity=severity,
                   kev_ransomware=ransomware)


P = Policy()


def test_default_policy_file_matches_spec():
    policy = load_policy()
    assert policy.rules.high.cvss_min == 7 and policy.rules.high.epss_min == 0.1
    assert policy.rules.medium.cvss_min == 7 and policy.rules.medium.epss_min == 0.05
    assert [policy.deadline(p) for p in sorted(Priority, reverse=True)] == [7, 30, 90, 180]
    assert policy.criticality.default == 2 and policy.criticality.bump_at == 3


# --- Urgente ---------------------------------------------------------------------

def test_urgent_when_in_kev_whatever_scores():
    d = classify(f(cvss=2.0, epss=0.0001, kev=True), P)
    assert d.priority is Priority.URGENT and d.reason.startswith("dans KEV")


def test_urgent_reason_mentions_ransomware():
    assert "rançongiciels" in classify(f(kev=True, ransomware=True), P).reason


# --- Haute -----------------------------------------------------------------------

def test_high_cvss_and_epss():
    d = classify(f(cvss=9.8, epss=0.43), P)
    assert d.priority is Priority.HIGH and d.reason == "CVSS 9.8 + EPSS 0.43"


def test_high_boundaries_are_inclusive():
    assert classify(f(cvss=7.0, epss=0.1), P).priority is Priority.HIGH


def test_high_requires_both_conditions():
    assert classify(f(cvss=6.9, epss=0.9), P).priority is Priority.MEDIUM
    assert classify(f(cvss=9.8, epss=0.0999), P).priority is Priority.MEDIUM


@pytest.mark.parametrize("severity", ["High", "high", "Critical"])
def test_high_without_cve_from_scanner_severity(severity):
    d = classify(f(cve=None, cvss=9.0, severity=severity), P)
    assert d.priority is Priority.HIGH
    assert d.reason.startswith("sans CVE") and "KEV/EPSS" in d.reason


# --- Moyenne ---------------------------------------------------------------------

def test_medium_cvss_only():
    d = classify(f(cvss=7.5, epss=0.01), P)
    assert d.priority is Priority.MEDIUM and d.reason.startswith("CVSS 7.5")


def test_medium_epss_only_boundary():
    d = classify(f(cvss=4.3, epss=0.05), P)
    assert d.priority is Priority.MEDIUM and d.reason.startswith("EPSS 0.05")


def test_medium_cvss_with_unknown_epss():
    d = classify(f(cvss=7.0, epss=None), P)
    assert d.priority is Priority.MEDIUM and "inconnu" in d.reason


def test_medium_without_cve():
    assert classify(f(cve=None, cvss=4.3, severity="Medium"), P).priority is Priority.MEDIUM


# --- Faible ----------------------------------------------------------------------

def test_low_below_thresholds():
    d = classify(f(cvss=6.9, epss=0.0499), P)
    assert d.priority is Priority.LOW and "sous les seuils" in d.reason


def test_low_without_any_score():
    assert classify(f(cvss=None, epss=None), P).priority is Priority.LOW


def test_low_without_cve():
    assert classify(f(cve=None, cvss=2.6, severity="Low"), P).priority is Priority.LOW


def test_no_cve_without_severity_uses_cvss():
    assert classify(f(cve=None, cvss=9.1, severity=""), P).priority is Priority.HIGH
    assert severity_from_cvss(9.0) == "Critical" and severity_from_cvss(6.9) == "Medium"


def test_no_cve_high_with_epss_values_is_ignored():
    # une détection sans CVE n'a jamais de donnée KEV/EPSS
    d = classify(f(cve=None, cvss=9.0, severity="High", kev=True, epss=0.9), P)
    assert d.priority is Priority.HIGH


# --- Criticité de l'hôte -----------------------------------------------------------

@pytest.mark.parametrize("base_kwargs, expected", [
    ({"cvss": 2.0}, Priority.MEDIUM),
    ({"cvss": 7.5, "epss": 0.0}, Priority.HIGH),
    ({"cvss": 9.8, "epss": 0.5}, Priority.URGENT),
    ({"kev": True}, Priority.URGENT),  # Urgente reste Urgente
])
def test_criticality_3_bumps_one_level(base_kwargs, expected):
    d = classify(f(**base_kwargs), P, criticality=3)
    assert d.priority is expected
    assert d.base_priority <= d.priority


def test_bump_is_explained_in_reason():
    d = classify(f(cvss=7.5, epss=0.0), P, criticality=3)
    assert d.bumped and "hôte critique (criticité 3)" in d.reason
    assert not classify(f(kev=True), P, criticality=3).bumped


@pytest.mark.parametrize("crit", [1, 2, None])
def test_no_bump_below_3_and_default_is_2(crit):
    d = classify(f(cvss=7.5, epss=0.0), P, criticality=crit)
    assert d.priority is Priority.MEDIUM and not d.bumped


def test_no_cve_medium_on_critical_host_becomes_high():
    assert classify(f(cve=None, cvss=5.0, severity="Medium"), P, 3).priority is Priority.HIGH


def test_thresholds_are_configurable():
    policy = Policy.model_validate({"rules": {"high": {"cvss_min": 9, "epss_min": 0.5}}})
    assert classify(f(cvss=8.0, epss=0.6), policy).priority is Priority.MEDIUM


def test_kev_rule_can_be_disabled():
    policy = Policy.model_validate({"rules": {"urgent": {"in_kev": False}}})
    assert classify(f(cvss=9.8, epss=0.9, kev=True), policy).priority is Priority.HIGH


def test_fmt_epss():
    assert fmt_epss(0.4321) == "0.43" and fmt_epss(0.004) == "<0.01"
    assert fmt_epss(0.998) == ">0.99" and fmt_epss(None) == "inconnu"
