"""
Nightly cron scheduler — triggers a review for configured repositories at midnight.
Runs inside the same process as main.py but can also be launched standalone.

Add repos to NIGHTLY_REPOS in your .env:
  NIGHTLY_REPOS=https://github.com/org/repo1.git,https://github.com/org/repo2.git
"""
import asyncio
import uuid
import structlog
from datetime import datetime, timezone
from temporalio.client import Client

from app.config import settings
from app.db.base import AsyncSessionLocal
from app.models.pipeline_run import PipelineRun
from app.workflow.code_review_workflow import CodeReviewWorkflow

log = structlog.get_logger()

NIGHTLY_REPOS: list[str] = [
    r.strip()
    for r in __import__("os").environ.get("NIGHTLY_REPOS", "").split(",")
    if r.strip()
]


async def run_nightly_reviews():
    if not NIGHTLY_REPOS:
        log.info("scheduler.nightly.no_repos_configured")
        return

    client = await Client.connect(settings.temporal_host, namespace=settings.temporal_namespace)

    async with AsyncSessionLocal() as db:
        for repo_url in NIGHTLY_REPOS:
            run_id = str(uuid.uuid4())
            run = PipelineRun(
                id=uuid.UUID(run_id),
                repo_url=repo_url,
                branch="main",
                status="PENDING",
                trigger_type="SCHEDULED",
            )
            db.add(run)
            await db.commit()

            await client.start_workflow(
                CodeReviewWorkflow.run,
                args=[run_id, repo_url, "main", "SCHEDULED"],
                id=f"review-{run_id}",
                task_queue=settings.temporal_task_queue,
            )
            log.info("scheduler.nightly.triggered", run_id=run_id, repo_url=repo_url)


async def schedule_loop():
    """Runs run_nightly_reviews() every day at midnight UTC."""
    while True:
        now = datetime.now(timezone.utc)
        next_midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        if next_midnight <= now:
            next_midnight = next_midnight.replace(day=now.day + 1)
        wait_seconds = (next_midnight - now).total_seconds()
        log.info("scheduler.next_run", seconds=wait_seconds)
        await asyncio.sleep(wait_seconds)
        await run_nightly_reviews()


if __name__ == "__main__":
    asyncio.run(schedule_loop())
