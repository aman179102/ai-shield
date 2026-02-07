from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

from .types import Action, ThreatLevel


@dataclass(frozen=True)
class Policy:
    # Simple level->action mapping designed to evolve into richer rule policies later.
    level_actions: Dict[ThreatLevel, Action]

    @staticmethod
    def default() -> "Policy":
        return Policy(
            level_actions={
                ThreatLevel.LOW: Action.ALLOW,
                ThreatLevel.MEDIUM: Action.WARN,
                ThreatLevel.HIGH: Action.BLOCK,
                ThreatLevel.CRITICAL: Action.BLOCK,
            }
        )

    def decide(self, level: ThreatLevel) -> Action:
        return self.level_actions.get(level, Action.WARN)
