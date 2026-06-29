from pydantic import BaseModel, Field


class CodeFile(BaseModel):
    file_path: str
    content: str
    language: str
    size_bytes: int
    file_type: str = "code"   # "code" | "dependency"


class CodeMap(BaseModel):
    repo_url: str
    branch: str
    detected_language: str
    detected_framework: str
    files: list[CodeFile]
    total_files: int


class IssueFound(BaseModel):
    file_path: str
    line_number: int | None = None
    issue_type: str
    severity: str                   # HIGH | MEDIUM | LOW
    confidence: int = Field(ge=0, le=100)
    description: str
    original_code: str = ""
    suggested_fix: str = ""


class CriticVerdict(BaseModel):
    verdict: str                    # CONFIRMED | FALSE_POSITIVE | NEEDS_MORE_CONTEXT
    reasoning: str
    adjusted_severity: str
    adjusted_confidence: int = Field(ge=0, le=100)


class FixResult(BaseModel):
    file_path: str
    fixed_code: str
    commit_message: str
    explanation: str


class IssueWithVerdict(BaseModel):
    issue: IssueFound
    verdict: CriticVerdict


class IssueWithFix(BaseModel):
    issue: IssueFound
    verdict: CriticVerdict
    fix: FixResult | None = None
