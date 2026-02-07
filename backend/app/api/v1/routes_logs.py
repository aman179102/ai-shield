from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.db.repo_attack_logs import AttackLogRepository
from app.infrastructure.db.session import db_session

router = APIRouter()


@router.get("/logs")
async def list_logs(
    limit: int = Query(default=50, ge=1, le=500),
    session: AsyncSession = Depends(db_session),
) -> dict:
    repo = AttackLogRepository(session)
    rows = await repo.list_recent(limit=limit)
    return {
        "items": [
            {
                "id": str(r.id),
                "created_at": r.created_at,
                "threat_level": r.threat_level,
                "action": r.action,
                "risk_score": r.risk_score,
                "confidence": r.confidence,
                "top_threat_type": r.top_threat_type,
                "report": r.report,
            }
            for r in rows
        ]
    }
