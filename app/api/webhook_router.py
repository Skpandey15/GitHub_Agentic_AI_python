import hashlib
import hmac
import json
import uuid
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession
from temporalio.client import Client

from app.config import settings
from app.db.base import get_db
from app.models.pipeline_run import PipelineRun
from app.workflow.code_review_workflow import CodeReviewWorkflow

router = APIRouter(prefix="/api/webhook", tags=["webhook"])
log = structlog.get_logger()


def _verify_signature(body: bytes, signature_header: str) -> bool:
    if not settings.github_webhook_secret:
        return True  # skip verification if no secret configured
    expected = "sha256=" + hmac.new(
        settings.github_webhook_secret.encode(),
        body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)


@router.post("/github")
async def github_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    body = await request.body()
    sig = request.headers.get("X-Hub-Signature-256", "")

    if not _verify_signature(body, sig):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    # Only handle push events to the default/main branch
    repo_url = payload.get("repository", {}).get("clone_url", "")
    branch_ref = payload.get("ref", "")
    branch = branch_ref.replace("refs/heads/", "") if branch_ref.startswith("refs/heads/") else "main"

    if not repo_url:
        return {"message": "No repository URL found, skipping"}

    run_id = str(uuid.uuid4())
    run = PipelineRun(
        id=uuid.UUID(run_id),
        repo_url=repo_url,
        branch=branch,
        status="PENDING",
        triggered_by="WEBHOOK",
    )
    db.add(run)
    await db.commit()

    try:
        client = await Client.connect(settings.temporal_host, namespace=settings.temporal_namespace)
        await client.start_workflow(
            CodeReviewWorkflow.run,
            args=[run_id, repo_url, branch, "WEBHOOK"],
            id=f"review-{run_id}",
            task_queue=settings.temporal_task_queue,
        )
    except Exception as e:
        log.error("webhook.temporal_start_failed", error=str(e))
        raise HTTPException(status_code=500, detail=str(e))

    log.info("webhook.triggered", run_id=run_id, repo_url=repo_url, branch=branch)
    return {"run_id": run_id, "message": "Review triggered by webhook"}
