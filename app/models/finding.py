import uuid
from datetime import datetime
from sqlalchemy import String, Integer, Text, DateTime, ForeignKey, CheckConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (CheckConstraint("confidence >= 0 AND confidence <= 100", name="ck_confidence_range"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    pipeline_run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("pipeline_runs.id", ondelete="CASCADE"), nullable=False
    )
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    line_number: Mapped[int | None] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(String(2000), nullable=False)
    issue_type: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)       # HIGH | MEDIUM | LOW
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(50), nullable=False)         # FIXED | SKIPPED | FALSE_POSITIVE
    original_code: Mapped[str | None] = mapped_column(Text)
    fixed_code: Mapped[str | None] = mapped_column(Text)
    commit_message: Mapped[str | None] = mapped_column(String(500))
    critic_reasoning: Mapped[str | None] = mapped_column(Text)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow
    )

    run: Mapped["PipelineRun"] = relationship(
        "PipelineRun", back_populates="findings", foreign_keys=[pipeline_run_id]
    )
