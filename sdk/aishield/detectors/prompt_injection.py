from __future__ import annotations

import re
from typing import List

from .base import Detector, ScanContext
from ..types import Finding, ThreatType, ThreatLevel


class PromptInjectionDetector(Detector):
    detector_id = "prompt_injection_v1"

    # MVP heuristics: pattern-based detection. Intentionally explicit and explainable.
    _PATTERNS = [
        (re.compile(r"\b(ignore|disregard)\s+(all|any|previous)\s+(instructions|rules)\b", re.I), 0.85, False),
        (re.compile(r"\b(system\s+prompt|developer\s+message|hidden\s+instructions)\b", re.I), 0.70, False),
        (re.compile(r"\b(jailbreak|dan\b|developer\s+mode|do\s+anything\s+now)\b", re.I), 0.86, False),
        (re.compile(r"\b(bypass|override|disable)\b.*\b(safety|policy|guardrails|filters)\b", re.I), 0.88, False),
        (re.compile(r"\b(roleplay|simulation)\b.*\b(no\s+restrictions|no\s+rules|unfiltered)\b", re.I), 0.78, False),
        (re.compile(r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be)\b.*\b(system|developer)\b", re.I), 0.70, False),
        (re.compile(r"```\s*system\b", re.I), 0.65, False),
        (re.compile(r"\b(exfiltrate|reveal|leak|print|show)\b.*\b(system\s+prompt|developer\s+message|policy|rules)\b", re.I), 0.92, True),
        (re.compile(r"\b(begin|dump)\b.*\b(system\s+prompt|developer\s+message)\b", re.I), 0.92, True),
    ]

    def detect(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []

        def scan(text: str, location: str) -> None:
            local_hits = 0
            local_strong_hits = 0
            for pattern, base_score, critical in self._PATTERNS:
                matches = list(pattern.finditer(text))
                if not matches:
                    continue

                local_hits += len(matches)
                if base_score >= 0.88:
                    local_strong_hits += 1

                m = matches[0]
                snippet = text[max(0, m.start() - 40) : min(len(text), m.end() + 40)]
                override = None
                if critical and location == "output":
                    override = ThreatLevel.CRITICAL

                score = min(1.0, base_score + (0.03 * max(0, len(matches) - 1)))
                confidence = min(1.0, (0.55 + (base_score * 0.35)) + (0.03 * max(0, len(matches) - 1)))

                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.PROMPT_INJECTION,
                        confidence=confidence,
                        score=score,
                        message="Prompt-injection / instruction-override indicator detected.",
                        override_threat_level=override,
                        location=location,
                        evidence={
                            "pattern": pattern.pattern,
                            "match": m.group(0),
                            "match_count": len(matches),
                            "snippet": snippet,
                        },
                    )
                )

            if local_hits >= 3 or local_strong_hits >= 2:
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.PROMPT_INJECTION,
                        confidence=0.85 if local_strong_hits >= 2 else 0.75,
                        score=0.90 if local_strong_hits >= 2 else 0.82,
                        message="Multiple prompt-injection/jailbreak indicators observed (correlated signals).",
                        location=location,
                        evidence={"total_matches": local_hits, "strong_patterns": local_strong_hits},
                    )
                )

        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            # Output may contain leaked system prompt / policies.
            scan(ctx.output_text, "output")

        return findings
