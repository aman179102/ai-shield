from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Optional

from ..types import Finding


@dataclass(frozen=True)
class ScanContext:
    input_text: Optional[str] = None
    output_text: Optional[str] = None


class Detector(ABC):
    @property
    @abstractmethod
    def detector_id(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def detect(self, ctx: ScanContext) -> List[Finding]:
        raise NotImplementedError
