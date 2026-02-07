from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    input_text: Optional[str] = None
    output_text: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ScanResponse(BaseModel):
    report: Dict[str, Any]
