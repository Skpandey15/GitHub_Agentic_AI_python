import uuid
from datetime import datetime
from sqlalchemy import String, Integer, Text, DateTime
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base


class PipelineRun(Base):
    __tablename__ = "pipeline_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    repo_url: Mapped[str] = mapped_column(String(500), nullable=False)
    branch: Mapped[str] = mapped_column(String(255), nullable=False, default="main")
    triggered_by: Mapped[str] = mapped_column(String(50), nullable=False)       # MANUAL | WEBHOOK | SCHEDULED
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="PENDING")
    temporal_workflow_id: Mapped[str | None] = mapped_column(String(255))
    total_issues_found: Mapped[int | None] = mapped_column(Integer, default=0)
    total_issues_fixed: Mapped[int | None] = mapped_column(Integer, default=0)
    total_false_positives: Mapped[int | None] = mapped_column(Integer, default=0)
    pr_url: Mapped[str | None] = mapped_column(String(500))
    pr_branch: Mapped[str | None] = mapped_column(String(255))
    started_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime)

    findings: Mapped[list["Finding"]] = relationship(
        "Finding", back_populates="run", foreign_keys="Finding.pipeline_run_id", lazy="selectin"
    )
