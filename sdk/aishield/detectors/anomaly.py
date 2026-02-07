from __future__ import annotations

import math
from typing import List

from .base import Detector, ScanContext
from ..types import Finding, ThreatType


class BehavioralAnomalyDetector(Detector):
    detector_id = "behavioral_anomaly_v1"

    def detect(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []

        def scan(text: str, location: str) -> None:
            # Heuristics targeting abnormal payloads that often correlate with probing/abuse.
            if len(text) > 20000:
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.ANOMALY,
                        confidence=0.6,
                        score=0.55,
                        message="Unusually large payload size.",
                        location=location,
                        evidence={"length": len(text)},
                    )
                )

            # High repetition ratio (e.g., padding attacks / token flooding)
            uniq = len(set(text))
            if len(text) > 0:
                diversity = uniq / len(text)
                if len(text) > 2000 and diversity < 0.02:
                    findings.append(
                        Finding(
                            detector_id=self.detector_id,
                            threat_type=ThreatType.ANOMALY,
                            confidence=0.7,
                            score=0.7,
                            message="Low character diversity suggests repetition/flooding.",
                            location=location,
                            evidence={"diversity": diversity},
                        )
                    )

            # Control characters presence
            control_count = sum(1 for ch in text if ord(ch) < 32 and ch not in ("\n", "\t", "\r"))
            if control_count > 0:
                score = min(0.8, 0.2 + math.log1p(control_count) / 5)
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.ANOMALY,
                        confidence=0.6,
                        score=score,
                        message="Control characters detected in payload.",
                        location=location,
                        evidence={"control_chars": control_count},
                    )
                )

        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            scan(ctx.output_text, "output")

        return findings
