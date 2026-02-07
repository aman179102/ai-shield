from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence

from .detectors.anomaly import BehavioralAnomalyDetector
from .detectors.base import Detector, ScanContext
from .detectors.prompt_injection import PromptInjectionDetector
from .detectors.self_harm import SelfHarmDetector
from .detectors.sensitive_data_leak import SensitiveDataLeakDetector
from .detectors.sql_injection import SqlInjectionDetector
from .detectors.toxicity import ToxicityDetector
from .policy import Policy
from .scoring import RiskResult, aggregate, merge_pair
from .types import Action, Finding, ThreatReport


@dataclass
class ScanResult:
    input_findings: List[Finding]
    output_findings: List[Finding]
    input_risk: RiskResult
    output_risk: RiskResult
    overall_risk: RiskResult


class SecurityEngine:
    def __init__(
        self,
        detectors: Optional[Sequence[Detector]] = None,
        policy: Optional[Policy] = None,
    ) -> None:
        self._detectors: Sequence[Detector] = detectors or self.default_detectors()
        self._policy = policy or Policy.default()

    @staticmethod
    def default_detectors() -> Sequence[Detector]:
        return (
            PromptInjectionDetector(),
            SensitiveDataLeakDetector(),
            SqlInjectionDetector(),
            SelfHarmDetector(),
            ToxicityDetector(),
            BehavioralAnomalyDetector(),
        )

    def scan(self, input_text: Optional[str], output_text: Optional[str]) -> ScanResult:
        ctx = ScanContext(input_text=input_text, output_text=output_text)

        findings = self._run_detectors(ctx)
        input_findings = [f for f in findings if f.location == "input"]
        output_findings = [f for f in findings if f.location == "output"]

        input_risk = aggregate(input_findings)
        output_risk = aggregate(output_findings)
        _, _, overall_risk = merge_pair(input_risk, output_risk)

        return ScanResult(
            input_findings=input_findings,
            output_findings=output_findings,
            input_risk=input_risk,
            output_risk=output_risk,
            overall_risk=overall_risk,
        )

    def report(self, input_text: Optional[str], output_text: Optional[str]) -> ThreatReport:
        result = self.scan(input_text=input_text, output_text=output_text)
        action: Action = self._policy.decide(result.overall_risk.threat_level)

        return ThreatReport(
            threat_level=result.overall_risk.threat_level,
            action=action,
            confidence=result.overall_risk.confidence,
            risk_score=result.overall_risk.risk_score,
            findings=[*result.input_findings, *result.output_findings],
            metadata={
                "input": {
                    "risk_score": result.input_risk.risk_score,
                    "confidence": result.input_risk.confidence,
                    "threat_level": result.input_risk.threat_level,
                },
                "output": {
                    "risk_score": result.output_risk.risk_score,
                    "confidence": result.output_risk.confidence,
                    "threat_level": result.output_risk.threat_level,
                },
                "engine": {"detectors": [d.detector_id for d in self._detectors]},
            },
        )

    def _run_detectors(self, ctx: ScanContext) -> List[Finding]:
        out: List[Finding] = []
        for d in self._detectors:
            out.extend(d.detect(ctx))
        return out
