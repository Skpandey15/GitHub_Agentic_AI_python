import structlog
from temporalio import activity

from app.agents.analyser_agent import AnalyserAgent
from app.agents.critic_agent import CriticAgent
from app.agents.dependency_agent import DependencyAgent
from app.agents.fixer_agent import FixerAgent
from app.agents.vuln_pattern_agent import VulnPatternAgent
from app.config import settings
from app.schemas.agents import CodeMap, IssueFound, CriticVerdict, FixResult

log = structlog.get_logger()


@activity.defn
async def analyse_code(code_map_dict: dict) -> list[dict]:
    code_map = CodeMap(**code_map_dict)
    agent = AnalyserAgent()
    issues = agent.analyse_code(code_map)
    return [i.model_dump() for i in issues]


@activity.defn
async def scan_dependencies(code_map_dict: dict) -> list[dict]:
    code_map = CodeMap(**code_map_dict)
    agent = DependencyAgent()
    issues = agent.scan_dependencies(code_map)
    return [i.model_dump() for i in issues]


@activity.defn
async def scan_vuln_patterns(code_map_dict: dict, dep_issues: list[dict]) -> list[dict]:
    """Scan source code for exploitation patterns tied to confirmed vulnerable dependencies."""
    code_map = CodeMap(**code_map_dict)
    dep_issue_objs = [IssueFound(**i) for i in dep_issues]
    agent = VulnPatternAgent()
    issues = agent.scan_patterns(code_map, dep_issue_objs)
    return [i.model_dump() for i in issues]


@activity.defn
async def review_finding(issue_dict: dict, relevant_code: str) -> dict:
    issue = IssueFound(**issue_dict)
    agent = CriticAgent()
    verdict = agent.review_finding(issue, relevant_code)
    return verdict.model_dump()


@activity.defn
async def generate_fix(issue_dict: dict, original_code: str) -> dict | None:
    issue = IssueFound(**issue_dict)

    # Eligibility filter: CONFIRMED + HIGH/MEDIUM + confidence >= threshold
    if issue.confidence < settings.confidence_threshold:
        log.info("llm_activities.generate_fix.skipped_confidence", file=issue.file_path)
        return None
    if issue.severity not in ("HIGH", "MEDIUM"):
        log.info("llm_activities.generate_fix.skipped_severity", file=issue.file_path, severity=issue.severity)
        return None

    agent = FixerAgent()
    fix = agent.generate_fix(issue, original_code)
    result = fix.model_dump()
    result["issue_type"] = issue.issue_type
    result["severity"] = issue.severity
    return result
