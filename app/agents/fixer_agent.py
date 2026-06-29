import json
import structlog
from app.agents.base import get_llm_client, call_llm, parse_json_response, sanitize_code_content
from app.schemas.agents import IssueFound, FixResult

log = structlog.get_logger()

SYSTEM_PROMPT = """You are an expert software engineer. Generate a minimal, targeted fix for the given security issue.

Constraints:
- Fix the file identified in the issue's file_path. Return the complete fixed file content in fixed_code (not a diff).
- Use conventional commit message style: fix(security): <description>
- Be conservative — fix only what is necessary, do not refactor surrounding code.

IMPORTANT — Gradle multi-file awareness:
- If the issue is in gradle.properties: update the version value (e.g. springBootVersion=2.6.6 → springBootVersion=3.2.5).
  Do NOT modify build.gradle. The properties file IS the fix target.
- If the issue is in build.gradle with hardcoded version strings: update those version strings directly.
- For Spring Boot 2.x → upgrade target: 3.2.5 (latest stable, Java 17+ required)
- For spring-kafka 2.x → upgrade to 3.1.x (compatible with Spring Boot 3)
- For postgresql JDBC 42.3.x → upgrade to 42.7.3
- For commons-collections < 3.2.2 → upgrade to 3.2.2
- For log4j 2.x < 2.17.1 → upgrade to 2.23.1
- Also bump sourceCompatibility/java.version to 17 when upgrading to Spring Boot 3

Return a JSON object:
{
  "file_path": "<same file path as the issue — do not change this>",
  "fixed_code": "<complete corrected file content>",
  "commit_message": "fix(security): <short description>",
  "explanation": "<what was changed and why, including CVE fixed>"
}

Return ONLY the JSON object. No prose, no markdown fences."""


class FixerAgent:
    def __init__(self):
        self.client = get_llm_client()

    def generate_fix(self, issue: IssueFound, original_code: str) -> FixResult:
        user_message = json.dumps({
            "issue": issue.model_dump(),
            "original_file_content": sanitize_code_content(original_code),
        })

        raw = call_llm(self.client, SYSTEM_PROMPT, user_message)
        data = parse_json_response(raw)
        fix = FixResult(**data)

        log.info("fixer_agent.fix_generated", file=fix.file_path, commit=fix.commit_message)
        return fix
