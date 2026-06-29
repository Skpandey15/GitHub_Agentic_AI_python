from __future__ import annotations
import uuid
import strawberry
from strawberry.fastapi import GraphQLRouter
from sqlalchemy import select
from app.db.base import AsyncSessionLocal
from app.models.pipeline_run import PipelineRun as PipelineRunModel
from app.models.finding import Finding as FindingModel


@strawberry.type
class FindingType:
    id: str
    file_path: str
    line_number: int | None
    issue_type: str
    severity: str
    confidence: int
    status: str
    description: str
    original_code: str | None
    fixed_code: str | None
    commit_message: str | None
    critic_reasoning: str | None
    detected_at: str


@strawberry.type
class PipelineRunType:
    id: str
    repo_url: str
    branch: str
    status: str
    triggered_by: str
    total_issues_found: int | None
    total_issues_fixed: int | None
    total_false_positives: int | None
    pr_url: str | None
    pr_branch: str | None
    started_at: str
    completed_at: str | None
    findings: list[FindingType]


def _map_finding(f: FindingModel) -> FindingType:
    return FindingType(
        id=str(f.id),
        file_path=f.file_path,
        line_number=f.line_number,
        issue_type=f.issue_type,
        severity=f.severity,
        confidence=f.confidence,
        status=f.status,
        description=f.description,
        original_code=f.original_code,
        fixed_code=f.fixed_code,
        commit_message=f.commit_message,
        critic_reasoning=f.critic_reasoning,
        detected_at=f.detected_at.isoformat(),
    )


def _map_run(r: PipelineRunModel) -> PipelineRunType:
    return PipelineRunType(
        id=str(r.id),
        repo_url=r.repo_url,
        branch=r.branch,
        status=r.status,
        triggered_by=r.triggered_by,
        total_issues_found=r.total_issues_found,
        total_issues_fixed=r.total_issues_fixed,
        total_false_positives=r.total_false_positives,
        pr_url=r.pr_url,
        pr_branch=r.pr_branch,
        started_at=r.started_at.isoformat(),
        completed_at=r.completed_at.isoformat() if r.completed_at else None,
        findings=[_map_finding(f) for f in r.findings],
    )


@strawberry.type
class Query:
    @strawberry.field
    async def all_runs(self) -> list[PipelineRunType]:
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(PipelineRunModel).order_by(PipelineRunModel.started_at.desc())
            )
            runs = result.scalars().all()
            return [_map_run(r) for r in runs]

    @strawberry.field
    async def pipeline_run(self, id: str) -> PipelineRunType | None:
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(PipelineRunModel).where(PipelineRunModel.id == uuid.UUID(id))
            )
            run = result.scalar_one_or_none()
            return _map_run(run) if run else None


schema = strawberry.Schema(query=Query)
graphql_router = GraphQLRouter(schema, graphql_ide="graphiql")
