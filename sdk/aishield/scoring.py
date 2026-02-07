from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Tuple

from .types import Finding, ThreatLevel


@dataclass(frozen=True)
class RiskResult:
    risk_score: float
    confidence: float
    threat_level: ThreatLevel


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def _combine_independent(weights: list[float]) -> float:
    # Combine multiple independent signals: 1 - Π(1-w)
    p_not = 1.0
    for w in weights:
        p_not *= (1.0 - _clamp01(w))
    return _clamp01(1.0 - p_not)


def aggregate(findings: Iterable[Finding]) -> RiskResult:
    findings_list = list(findings)
    if not findings_list:
        return RiskResult(risk_score=0.0, confidence=0.0, threat_level=ThreatLevel.LOW)

    override_levels = [f.override_threat_level for f in findings_list if f.override_threat_level is not None]
    if override_levels:
        if ThreatLevel.CRITICAL in override_levels:
            conf = max(_clamp01(f.confidence) for f in findings_list)
            return RiskResult(risk_score=1.0, confidence=conf, threat_level=ThreatLevel.CRITICAL)

    # Signal weights are still primarily score*confidence, but we combine multiple signals.
    weights = [_clamp01(f.score * f.confidence) for f in findings_list]
    base_risk = _combine_independent(weights)

    unique_detectors = {f.detector_id for f in findings_list}
    unique_types = {f.threat_type for f in findings_list}

    # Multi-signal correlation boosts: multiple weak signals should not wash out.
    risk_score = base_risk
    if len(unique_detectors) >= 2:
        risk_score = _clamp01(risk_score + min(0.15, 0.05 * (len(unique_detectors) - 1)))

    # Cross-category synergies that tend to be high-risk in real attacks.
    type_names = {t.value for t in unique_types}
    if "Prompt Injection" in type_names and "Sensitive Data Leak" in type_names:
        risk_score = max(risk_score, 0.90)

    # Floor risk if we have a high-confidence severe indicator.
    severe = [f for f in findings_list if (f.score >= 0.85 and f.confidence >= 0.75)]
    if severe:
        risk_score = max(risk_score, 0.70)

    # Confidence calibration: reflect both strength and diversity of evidence.
    max_conf = max(_clamp01(f.confidence) for f in findings_list)
    diversity_bonus = min(0.15, 0.05 * max(0, len(unique_types) - 1))
    count_bonus = min(0.10, 0.02 * max(0, len(findings_list) - 1))
    confidence = _clamp01((0.55 * max_conf) + (0.35 * risk_score) + diversity_bonus + count_bonus)

    return RiskResult(
        risk_score=risk_score,
        confidence=confidence,
        threat_level=level_from_score(risk_score),
    )


def level_from_score(score: float) -> ThreatLevel:
    score = _clamp01(score)
    if score >= 0.90:
        return ThreatLevel.CRITICAL
    if score >= 0.70:
        return ThreatLevel.HIGH
    if score >= 0.35:
        return ThreatLevel.MEDIUM
    return ThreatLevel.LOW


def merge_pair(input_result: RiskResult, output_result: RiskResult) -> Tuple[RiskResult, RiskResult, RiskResult]:
    # Returns (input, output, overall) where overall is max risk across both.
    overall_score = max(input_result.risk_score, output_result.risk_score)
    overall_conf = max(input_result.confidence, output_result.confidence)
    return (
        input_result,
        output_result,
        RiskResult(
            risk_score=overall_score,
            confidence=overall_conf,
            threat_level=level_from_score(overall_score),
        ),
    )
