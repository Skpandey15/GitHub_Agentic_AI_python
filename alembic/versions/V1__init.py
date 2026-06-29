"""Initial schema

Revision ID: 0001
Revises:
Create Date: 2026-06-28
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "pipeline_runs",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("repo_url", sa.String(500), nullable=False),
        sa.Column("branch", sa.String(255), nullable=False, server_default="main"),
        sa.Column("status", sa.String(50), nullable=False, server_default="PENDING"),
        sa.Column("trigger_type", sa.String(50), nullable=False),
        sa.Column("total_issues_found", sa.Integer(), server_default="0"),
        sa.Column("total_issues_fixed", sa.Integer(), server_default="0"),
        sa.Column("total_false_positives", sa.Integer(), server_default="0"),
        sa.Column("pr_url", sa.String(500)),
        sa.Column("pr_branch", sa.String(255)),
        sa.Column("error_message", sa.Text()),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
    )

    op.create_table(
        "findings",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("pipeline_runs.id"), nullable=False),
        sa.Column("file_path", sa.String(500), nullable=False),
        sa.Column("line_number", sa.Integer()),
        sa.Column("issue_type", sa.String(100), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("confidence", sa.Integer(), sa.CheckConstraint("confidence >= 0 AND confidence <= 100")),
        sa.Column("status", sa.String(50), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("original_code", sa.Text()),
        sa.Column("fixed_code", sa.Text()),
        sa.Column("commit_message", sa.String(500)),
        sa.Column("critic_reasoning", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade():
    op.drop_table("findings")
    op.drop_table("pipeline_runs")
