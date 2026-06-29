import uuid
import structlog
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from temporalio.client import Client

from app.config import settings
from app.db.base import get_db
from app.models.pipeline_run import PipelineRun
from app.schemas.trigger import TriggerRequest, TriggerResponse
from app.workflow.code_review_workflow import CodeReviewWorkflow

router = APIRouter(prefix="/api/review", tags=["review"])
log = structlog.get_logger()


@router.post("/trigger", response_model=TriggerResponse)
async def trigger_review(body: TriggerRequest, db: AsyncSession = Depends(get_db)):
    run_id = str(uuid.uuid4())

    run = PipelineRun(
        id=uuid.UUID(run_id),
        repo_url=body.repo_url,
        branch=body.branch,
        status="PENDING",
        triggered_by="MANUAL",
    )
    db.add(run)
    await db.commit()

    try:
        client = await Client.connect(settings.temporal_host, namespace=settings.temporal_namespace)
        await client.start_workflow(
            CodeReviewWorkflow.run,
            args=[run_id, body.repo_url, body.branch, "MANUAL"],
            id=f"review-{run_id}",
            task_queue=settings.temporal_task_queue,
        )
    except Exception as e:
        log.error("trigger.temporal_start_failed", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to start workflow: {e}")

    log.info("trigger.workflow_started", run_id=run_id, repo_url=body.repo_url)
    return TriggerResponse(run_id=run_id, status="PENDING", message="Review workflow started")
