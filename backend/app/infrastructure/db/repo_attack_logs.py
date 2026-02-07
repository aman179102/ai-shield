from __future__ import annotations

from typing import Sequence

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from aishield.types import ThreatReport

from .models import AttackLog


class AttackLogRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, report: ThreatReport) -> AttackLog:
        top_type = report.findings[0].threat_type.value if report.findings else None
        row = AttackLog(
            threat_level=report.threat_level.value,
            action=report.action.value,
            risk_score=report.risk_score,
            confidence=report.confidence,
            top_threat_type=top_type,
            report=report.model_dump(mode="json"),
        )
        self._session.add(row)
        await self._session.commit()
        await self._session.refresh(row)
        return row

    async def list_recent(self, limit: int = 50) -> Sequence[AttackLog]:
        stmt = select(AttackLog).order_by(desc(AttackLog.created_at)).limit(limit)
        res = await self._session.execute(stmt)
        return res.scalars().all()
