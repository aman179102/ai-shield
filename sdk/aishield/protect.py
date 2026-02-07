from __future__ import annotations

from typing import Optional

from .engine import SecurityEngine
from .policy import Policy
from .types import ThreatReport


def protect(
    *,
    input_text: Optional[str] = None,
    output_text: Optional[str] = None,
    policy: Optional[Policy] = None,
    engine: Optional[SecurityEngine] = None,
) -> ThreatReport:
    """One-call API to scan LLM input+output and return a structured risk report.

    The SDK runs locally for latency + privacy. Teams enforce decisions using `report.action`.
    """

    _engine = engine or SecurityEngine(policy=policy)
    return _engine.report(input_text=input_text, output_text=output_text)
