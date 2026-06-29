import asyncio
import structlog
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from app.config import settings
from app.db.base import engine
from app.models import PipelineRun, Finding  # noqa: F401 — registers models with Base
from app.db.base import Base
from app.api import trigger_router, status_router, webhook_router
from app.graphql.schema import graphql_router
from app.worker import main as start_worker

log = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables (Alembic handles migrations in production; this covers dev)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Start the Temporal worker in the background
    worker_task = asyncio.create_task(start_worker())
    log.info("app.startup", port=settings.app_port)

    yield

    worker_task.cancel()
    try:
        await worker_task
    except asyncio.CancelledError:
        pass
    await engine.dispose()


app = FastAPI(
    title="Multi-Agent GitHub Code Review & Auto-Fix",
    version="1.0.0",
    lifespan=lifespan,
)

# REST routers
app.include_router(trigger_router)
app.include_router(status_router)
app.include_router(webhook_router)

# GraphQL (Strawberry — includes /graphql and /graphiql)
app.include_router(graphql_router, prefix="/graphql")


@app.get("/health", tags=["ops"])
async def health():
    return JSONResponse({"status": "UP"})


@app.get("/", include_in_schema=False)
async def root():
    return JSONResponse({"message": "Multi-Agent GitHub Review API", "docs": "/docs", "graphiql": "/graphql"})
