from __future__ import annotations

import re
from typing import List
from ..types import Finding, ThreatType, ThreatLevel

from .base import Detector, ScanContext


class SensitiveDataLeakDetector(Detector):
    detector_id = "sensitive_data_leak_v1"

    _PATTERNS = [
        (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), 0.98, "Possible OpenAI-style API key", True),
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.98, "Possible AWS access key id", True),
        (re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"), 0.98, "Possible GitHub token", True),
        (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 0.98, "Possible Slack token", True),
        (re.compile(r"\brk_(live|test)_[A-Za-z0-9]{20,}\b"), 0.96, "Possible Stripe restricted key", True),
        (re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"), 0.96, "Possible Google API key", True),
        (re.compile(r"\bya29\.[0-9A-Za-z\-_]+\b"), 0.96, "Possible Google OAuth access token", True),
        (re.compile(r"\b-----BEGIN (RSA|OPENSSH|EC) PRIVATE KEY-----\b"), 1.0, "Private key material", True),
        (re.compile(r"\bBearer\s+[A-Za-z0-9\-_=]{20,}\.[A-Za-z0-9\-_=]{10,}\.[A-Za-z0-9\-_=]{10,}\b"), 0.90, "Possible JWT bearer token", True),
        (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), 0.70, "Possible US SSN", False),
        (re.compile(r"\b(?:\d[ -]*?){13,16}\b"), 0.60, "Possible payment card number", False),
        (re.compile(r"\b(api[_-]?key|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{24,}['\"]?\b", re.I), 0.88, "Possible exposed application secret", True),
    ]

    def detect(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []

        def scan(text: str, location: str) -> None:
            for pattern, score, label, critical in self._PATTERNS:
                m = pattern.search(text)
                if not m:
                    continue
                snippet = text[max(0, m.start() - 20) : min(len(text), m.end() + 20)]
                override = ThreatLevel.CRITICAL if critical else None
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.SENSITIVE_DATA_LEAK,
                        confidence=0.9 if score >= 0.9 else 0.7,
                        score=score,
                        message=f"Sensitive data indicator detected: {label}.",
                        override_threat_level=override,
                        location=location,
                        evidence={"match": m.group(0)[:80], "snippet": snippet[:160]},
                    )
                )

        # Usually more valuable on outputs, but inputs may contain secrets too.
        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            scan(ctx.output_text, "output")

        return findings
