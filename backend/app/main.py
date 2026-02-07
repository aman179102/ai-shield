from fastapi import FastAPI
import logging

from app.api.v1.routes_health import router as health_router
from app.api.v1.routes_logs import router as logs_router
from app.api.v1.routes_scan import router as scan_router
from app.core.logging import configure_logging
from app.infrastructure.db.models import Base
from app.infrastructure.db.session import get_engine
from app.middleware.response_inspector import AIResponseInspectorMiddleware


def create_app() -> FastAPI:
    configure_logging()

    app = FastAPI(title="AIShield", version="0.1.0")

    app.add_middleware(AIResponseInspectorMiddleware, enabled=False)

    app.include_router(health_router, prefix="/api/v1", tags=["health"])
    app.include_router(scan_router, prefix="/api/v1", tags=["scan"])
    app.include_router(logs_router, prefix="/api/v1", tags=["logs"])

    return app


app = create_app()


@app.on_event("startup")
async def _startup() -> None:
    engine = get_engine()
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    except Exception:
        logging.getLogger(__name__).warning(
            "Database unavailable at startup; continuing without DB."
        )
