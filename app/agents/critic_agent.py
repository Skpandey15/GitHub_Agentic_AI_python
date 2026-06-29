import json
import structlog
from app.agents.base import get_llm_client, call_llm, parse_json_response
from app.schemas.agents import IssueFound, CriticVerdict

log = structlog.get_logger()

SYSTEM_PROMPT = """You are a balanced senior engineer acting as an adversarial code reviewer.
Your job is to verify whether a reported finding is genuine or a false positive.

Rules:
- CONFIRM: the vulnerable code is visible in the snippet AND the risk is real in context. Do not require 100% certainty — if a reasonable engineer would fix this before shipping, CONFIRM it.
- FALSE_POSITIVE: the code handles the case correctly, the finding misread the code, or it is purely theoretical with no realistic trigger.
- NEEDS_MORE_CONTEXT: the snippet is too short to judge — e.g. the relevant null check or error handler is likely in a different file.

Do NOT automatically reject MEDIUM or LOW severity findings. A NPE risk, a swallowed exception, or a Kafka auto-offset-reset misconfiguration is a real issue even if not a direct RCE.

Analyse the finding against the provided code snippet and respond with a JSON object:
{
  "verdict": "<CONFIRMED|FALSE_POSITIVE|NEEDS_MORE_CONTEXT>",
  "reasoning": "<your detailed reasoning for the verdict>",
  "adjusted_severity": "<HIGH|MEDIUM|LOW>",
  "adjusted_confidence": <0-100>
}

Return ONLY the JSON object. No prose, no markdown fences."""


class CriticAgent:
    def __init__(self):
        self.client = get_llm_client()

    def review_finding(self, issue: IssueFound, relevant_code: str) -> CriticVerdict:
        user_message = json.dumps({
            "finding": issue.model_dump(),
            "relevant_code": relevant_code,
        })

        raw = call_llm(self.client, SYSTEM_PROMPT, user_message)
        data = parse_json_response(raw)
        verdict = CriticVerdict(**data)

        log.debug(
            "critic_agent.verdict",
            file=issue.file_path,
            issue_type=issue.issue_type,
            verdict=verdict.verdict,
        )
        return verdict
