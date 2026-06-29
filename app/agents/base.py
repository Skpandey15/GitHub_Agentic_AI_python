import json
import re
from app.config import settings

# Patterns that indicate a prompt injection attempt embedded in source code.
# These are stripped before content is sent to the LLM.
_INJECTION_PATTERNS = re.compile(
    r'(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?'
    r'|system\s*:\s*you\s+are'
    r'|\[INST\]|\[/INST\]'
    r'|<\|im_start\|>|<\|im_end\|>'
    r'|###\s*instruction'
    r'|you\s+are\s+now\s+a'
    r'|pretend\s+you\s+are'
    r'|act\s+as\s+if\s+you\s+are'
    r'|disregard\s+(all\s+)?previous'
    r'|forget\s+(all\s+)?previous\s+instructions?)'
)


def get_llm_client():
    if settings.llm_provider == "anthropic":
        import anthropic
        return anthropic.Anthropic(api_key=settings.anthropic_api_key)
    else:
        import openai
        return openai.OpenAI(api_key=settings.openai_api_key)


def call_llm(client, system_prompt: str, user_message: str) -> str:
    if settings.llm_provider == "anthropic":
        response = client.messages.create(
            model=settings.llm_model,
            max_tokens=4096,
            system=system_prompt,
            messages=[{"role": "user", "content": user_message}],
        )
        return response.content[0].text
    else:
        response = client.chat.completions.create(
            model=settings.llm_model,
            max_tokens=4096,
            temperature=0.1,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message},
            ],
        )
        return response.choices[0].message.content


def sanitize_code_content(content: str) -> str:
    """Replace prompt-injection patterns in source code with a safe placeholder."""
    if not content:
        return content
    return _INJECTION_PATTERNS.sub("[REDACTED:INJECTION_ATTEMPT]", content)


def parse_json_response(text: str) -> list | dict:
    text = text.strip()
    # strip markdown code fences if present
    if text.startswith("```"):
        lines = text.splitlines()
        text = "\n".join(lines[1:-1])
    return json.loads(text)
