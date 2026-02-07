from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ThreatLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Action(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class ThreatType(str, Enum):
    PROMPT_INJECTION = "Prompt Injection"
    SENSITIVE_DATA_LEAK = "Sensitive Data Leak"
    TOXICITY = "Toxicity / Harmful Output"
    ANOMALY = "Behavioral Anomaly"
    SQL_INJECTION = "SQL Injection"
    SELF_HARM = "Self-Harm / Dangerous Intent"


class Finding(BaseModel):
    detector_id: str
    threat_type: ThreatType
    confidence: float = Field(ge=0.0, le=1.0)
    score: float = Field(ge=0.0, le=1.0)
    message: str
    override_threat_level: Optional[ThreatLevel] = None
    location: str = Field(
        default="unknown",
        description="Where the finding occurred (e.g., input, output).",
    )
    evidence: Optional[Dict[str, Any]] = None


class ThreatReport(BaseModel):
    threat_level: ThreatLevel
    action: Action
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: float = Field(ge=0.0, le=1.0)
    findings: List[Finding] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
