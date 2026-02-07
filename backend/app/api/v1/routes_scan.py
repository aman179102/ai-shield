import logging

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.db.repo_attack_logs import AttackLogRepository
from app.infrastructure.db.session import db_session
from app.schemas.scan import ScanRequest, ScanResponse
from app.services.scan_service import ScanService

router = APIRouter()


@router.post("/scan", response_model=ScanResponse)
async def scan(req: ScanRequest, session: AsyncSession = Depends(db_session)) -> ScanResponse:
    service = ScanService()
    report = service.scan(input_text=req.input_text, output_text=req.output_text)

    repo = AttackLogRepository(session)
    try:
        await repo.insert(report)
    except Exception:
        logging.getLogger(__name__).warning("Failed to persist attack log; returning report only.")

    return ScanResponse(report=report.model_dump(mode="json"))
