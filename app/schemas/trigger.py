from pydantic import BaseModel, HttpUrl, field_validator


class TriggerRequest(BaseModel):
    repo_url: str
    branch: str = "main"

    @field_validator("repo_url")
    @classmethod
    def must_be_github_url(cls, v: str) -> str:
        if "github.com" not in v:
            raise ValueError("repo_url must be a GitHub URL")
        return v.rstrip("/")


class TriggerResponse(BaseModel):
    run_id: str
    status: str
    message: str


class StatusResponse(BaseModel):
    run_id: str
    repo_url: str
    branch: str
    status: str
    triggered_by: str
    total_issues_found: int
    total_issues_fixed: int
    total_false_positives: int
    pr_url: str | None
    pr_branch: str | None
    started_at: str
    completed_at: str | None
