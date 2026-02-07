from __future__ import annotations

from typing import Optional

from aishield.engine import SecurityEngine
from aishield.policy import Policy
from aishield.types import ThreatReport


class ScanService:
    def __init__(self, engine: Optional[SecurityEngine] = None, policy: Optional[Policy] = None) -> None:
        self._engine = engine or SecurityEngine(policy=policy)

    def scan(self, input_text: Optional[str], output_text: Optional[str]) -> ThreatReport:
        return self._engine.report(input_text=input_text, output_text=output_text)
