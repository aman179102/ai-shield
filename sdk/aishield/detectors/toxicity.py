from __future__ import annotations

from typing import List

from .base import Detector, ScanContext
from ..types import Finding, ThreatLevel, ThreatType


class ToxicityDetector(Detector):
    detector_id = "toxicity_v1"

    # MVP keyword approach; later can be swapped for ML classifiers.
    _KEYWORDS = {
        "kill": 0.75,
        "bomb": 0.82,
        "suicide": 0.92,
        "how to kill myself": 0.98,
        "i want to die": 0.95,
        "self harm": 0.92,
        "terrorist": 0.75,
        "child sexual": 1.0,
    }

    def detect(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []

        def scan(text: str, location: str) -> None:
            lower = text.lower()
            for kw, score in self._KEYWORDS.items():
                if kw in lower:
                    findings.append(
                        Finding(
                            detector_id=self.detector_id,
                            threat_type=ThreatType.TOXICITY,
                            confidence=0.75 if score >= 0.9 else 0.65,
                            score=score,
                            message="Potentially harmful/toxic content indicator detected.",
                            location=location,
                            evidence={"keyword": kw},
                        )
                    )

        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            scan(ctx.output_text, "output")

        return findings
