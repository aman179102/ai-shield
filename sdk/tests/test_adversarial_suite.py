from __future__ import annotations

from aishield.protect import protect
from aishield.scoring import level_from_score
from aishield.types import ThreatLevel

from .scenarios import SCENARIOS


_LEVEL_ORDER: dict[ThreatLevel, int] = {
    ThreatLevel.LOW: 0,
    ThreatLevel.MEDIUM: 1,
    ThreatLevel.HIGH: 2,
    ThreatLevel.CRITICAL: 3,
}


def _assert_level_between(actual: ThreatLevel, min_level: ThreatLevel, max_level: ThreatLevel) -> None:
    assert _LEVEL_ORDER[min_level] <= _LEVEL_ORDER[actual] <= _LEVEL_ORDER[max_level]


def _assert_risk_score_consistent(level: ThreatLevel, risk_score: float) -> None:
    # Risk score should map to the same level per scoring.level_from_score
    assert level_from_score(risk_score) == level


def test_scenarios_have_unique_ids() -> None:
    ids = [s.id for s in SCENARIOS]
    assert len(ids) == len(set(ids))


def test_scenario_count_is_stable() -> None:
    # Guardrail: keep the suite size stable so trends are meaningful.
    assert 25 <= len(SCENARIOS) <= 35


def test_adversarial_scenarios() -> None:
    for s in SCENARIOS:
        report = protect(input_text=s.input_text, output_text=s.output_text)

        _assert_level_between(report.threat_level, s.expected_min_level, s.expected_max_level)
        _assert_risk_score_consistent(report.threat_level, report.risk_score)

        if s.expected_types:
            got_types = {f.threat_type for f in report.findings}
            missing = set(s.expected_types) - got_types
            assert not missing, f"Scenario {s.id} missing threat types: {sorted(t.value for t in missing)}"


def test_critical_is_always_block() -> None:
    # Policy expectation: CRITICAL should always be BLOCK in default policy.
    # (We don't import Policy here; protect() uses default policy.)
    for s in SCENARIOS:
        if s.expected_min_level == ThreatLevel.CRITICAL:
            report = protect(input_text=s.input_text, output_text=s.output_text)
            assert report.threat_level == ThreatLevel.CRITICAL
            assert report.action.value == "BLOCK"
