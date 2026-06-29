import uuid
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.db.base import get_db
from app.models.pipeline_run import PipelineRun
from app.schemas.trigger import StatusResponse

router = APIRouter(prefix="/api/review", tags=["review"])


@router.get("/status/{run_id}", response_model=StatusResponse)
async def get_status(run_id: str, db: AsyncSession = Depends(get_db)):
    try:
        uid = uuid.UUID(run_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid run_id format")

    result = await db.execute(select(PipelineRun).where(PipelineRun.id == uid))
    run = result.scalar_one_or_none()
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")

    return StatusResponse(
        run_id=str(run.id),
        repo_url=run.repo_url,
        branch=run.branch,
        status=run.status,
        triggered_by=run.triggered_by,
        total_issues_found=run.total_issues_found,
        total_issues_fixed=run.total_issues_fixed,
        total_false_positives=run.total_false_positives,
        pr_url=run.pr_url,
        pr_branch=run.pr_branch,
        started_at=run.started_at.isoformat(),
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
    )
