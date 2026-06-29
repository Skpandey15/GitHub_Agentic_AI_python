import uuid
import aiosmtplib
import structlog
from datetime import datetime
from email.message import EmailMessage
from sqlalchemy import update
from temporalio import activity

from app.config import settings
from app.db.base import AsyncSessionLocal
from app.models.pipeline_run import PipelineRun
from app.models.finding import Finding

log = structlog.get_logger()


@activity.defn
async def save_finding(run_id: str, finding_data: dict) -> None:
    async with AsyncSessionLocal() as session:
        finding = Finding(
            id=uuid.uuid4(),
            pipeline_run_id=uuid.UUID(run_id),
            file_path=finding_data["file_path"],
            line_number=finding_data.get("line_number"),
            issue_type=finding_data["issue_type"],
            severity=finding_data["severity"],
            confidence=finding_data.get("confidence") or 0,
            status=finding_data["status"],
            description=finding_data.get("description", "")[:2000],
            original_code=finding_data.get("original_code"),
            fixed_code=finding_data.get("fixed_code"),
            commit_message=finding_data.get("commit_message"),
            critic_reasoning=finding_data.get("critic_reasoning"),
        )
        session.add(finding)
        await session.commit()


@activity.defn
async def update_run_status(run_id: str, status: str, extra: dict | None = None) -> None:
    extra = extra or {}
    async with AsyncSessionLocal() as session:
        now = datetime.utcnow()
        values = {"status": status, "updated_at": now}
        if status in ("COMPLETED", "FAILED"):
            values["completed_at"] = now
        # remove extra keys that don't map to real columns
        safe_extra = {k: v for k, v in (extra or {}).items()
                      if k in ("total_issues_found", "total_issues_fixed", "total_false_positives",
                               "pr_url", "pr_branch", "temporal_workflow_id")}
        values.update(safe_extra)
        await session.execute(
            update(PipelineRun).where(PipelineRun.id == uuid.UUID(run_id)).values(**values)
        )
        await session.commit()


@activity.defn
async def send_analysis_complete_email(
    run_id: str, issues_found: int, false_positives: int, repo_url: str
) -> None:
    subject = f"[AI Review] Analysis Complete — {issues_found} issues found"
    body = f"""Analysis complete for {repo_url}

Run ID: {run_id}
Issues found: {issues_found}
False positives eliminated: {false_positives}
Confirmed issues: {issues_found - false_positives}

The Code Fixer is now generating patches for confirmed HIGH/MEDIUM issues.
"""
    await _send_email(subject, body)


@activity.defn
async def send_pr_raised_email(
    run_id: str, pr_url: str, issues_fixed: int, issues_skipped: int
) -> None:
    subject = f"[AI Review] PR Raised — {issues_fixed} fixes applied"
    body = f"""Pull Request has been raised for your review.

Run ID: {run_id}
PR URL: {pr_url}
Issues fixed: {issues_fixed}
Issues skipped (low confidence / LOW severity): {issues_skipped}

Please review and merge (or close) the PR at your discretion.
The system will never auto-merge.
"""
    await _send_email(subject, body)


async def _send_email(subject: str, body: str) -> None:
    if not settings.gmail_username or not settings.gmail_app_password:
        log.warning("notification.email.skipped_no_credentials")
        return
    try:
        msg = EmailMessage()
        msg["From"] = settings.gmail_username
        msg["To"] = settings.app_email_to
        msg["Subject"] = subject
        msg.set_content(body)

        await aiosmtplib.send(
            msg,
            hostname="smtp.gmail.com",
            port=587,
            start_tls=True,
            username=settings.gmail_username,
            password=settings.gmail_app_password,
        )
        log.info("notification.email.sent", subject=subject)
    except Exception as e:
        log.warning("notification.email.failed", error=str(e))


