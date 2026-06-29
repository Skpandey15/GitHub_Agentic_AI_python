"""Tests for CriticAgent — mocks OpenAI, verifies schema parsing and verdict logic."""
import json
from unittest.mock import patch, MagicMock
from app.agents.critic_agent import CriticAgent
from app.schemas.agents import IssueFound, CriticVerdict


def _make_issue(**kwargs):
    defaults = dict(
        file_path="src/Foo.java",
        line_number=10,
        issue_type="NULL_DEREFERENCE",
        severity="MEDIUM",
        confidence=80,
        description="NPE risk",
        original_code='message.key().equals("x")',
        suggested_fix='message.key() != null && message.key().equals("x")',
    )
    defaults.update(kwargs)
    return IssueFound(**defaults)


def _mock_llm_response(verdict: str, reasoning: str = "test"):
    return json.dumps({
        "verdict": verdict,
        "reasoning": reasoning,
        "adjusted_severity": "MEDIUM",
        "adjusted_confidence": 85,
    })


class TestCriticAgent:
    def test_confirmed_verdict(self):
        with patch("app.agents.critic_agent.call_llm", return_value=_mock_llm_response("CONFIRMED")):
            with patch("app.agents.critic_agent.get_llm_client", return_value=MagicMock()):
                agent = CriticAgent()
                verdict = agent.review_finding(_make_issue(), "String key = message.key();")
        assert isinstance(verdict, CriticVerdict)
        assert verdict.verdict == "CONFIRMED"

    def test_false_positive_verdict(self):
        with patch("app.agents.critic_agent.call_llm", return_value=_mock_llm_response("FALSE_POSITIVE", "null is handled")):
            with patch("app.agents.critic_agent.get_llm_client", return_value=MagicMock()):
                agent = CriticAgent()
                verdict = agent.review_finding(_make_issue(), "if (key != null) key.equals('x')")
        assert verdict.verdict == "FALSE_POSITIVE"
        assert "null is handled" in verdict.reasoning

    def test_needs_more_context_verdict(self):
        with patch("app.agents.critic_agent.call_llm", return_value=_mock_llm_response("NEEDS_MORE_CONTEXT")):
            with patch("app.agents.critic_agent.get_llm_client", return_value=MagicMock()):
                agent = CriticAgent()
                verdict = agent.review_finding(_make_issue(), "")
        assert verdict.verdict == "NEEDS_MORE_CONTEXT"

    def test_malformed_llm_response_raises(self):
        with patch("app.agents.critic_agent.call_llm", return_value="not json"):
            with patch("app.agents.critic_agent.get_llm_client", return_value=MagicMock()):
                agent = CriticAgent()
                with pytest.raises(Exception):
                    agent.review_finding(_make_issue(), "code")

import pytest
