"""
Temporal worker — run this as a separate process alongside the FastAPI app.
    python -m app.worker
"""
import asyncio
import structlog
from temporalio.client import Client
from temporalio.worker import Worker, UnsandboxedWorkflowRunner

from app.config import settings
from app.workflow.code_review_workflow import CodeReviewWorkflow
from app.activities.github_activities import read_repository, create_pull_request
from app.activities.llm_activities import analyse_code, scan_dependencies, scan_vuln_patterns, review_finding, generate_fix
from app.activities.notification_activities import (
    save_finding,
    update_run_status,
    send_analysis_complete_email,
    send_pr_raised_email,
)

log = structlog.get_logger()


async def main():
    client = await Client.connect(settings.temporal_host, namespace=settings.temporal_namespace)

    worker = Worker(
        client,
        task_queue=settings.temporal_task_queue,
        workflows=[CodeReviewWorkflow],
        workflow_runner=UnsandboxedWorkflowRunner(),
        activities=[
            read_repository,
            create_pull_request,
            analyse_code,
            scan_dependencies,
            scan_vuln_patterns,
            review_finding,
            generate_fix,
            save_finding,
            update_run_status,
            send_analysis_complete_email,
            send_pr_raised_email,
        ],
    )

    log.info("worker.starting", task_queue=settings.temporal_task_queue)
    await worker.run()


if __name__ == "__main__":
    asyncio.run(main())
