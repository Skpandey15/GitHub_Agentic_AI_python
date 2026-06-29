import json
import structlog
from app.agents.base import get_llm_client, call_llm, parse_json_response, sanitize_code_content
from app.schemas.agents import CodeMap, IssueFound

log = structlog.get_logger()

SYSTEM_PROMPT = """You are a senior security engineer. Analyse the provided source code files for security vulnerabilities and code quality issues.

=== WHAT TO CHECK ===

OWASP Top-10:
- SQL injection (string concatenation in queries, unparameterised JDBC calls)
- XSS (unescaped output in templates or REST responses)
- Hardcoded credentials, API keys, passwords, tokens in source code
- Missing authentication / authorisation on REST endpoints
- Insecure deserialization (ObjectInputStream, Jackson with polymorphic types)
- XXE (XML parsing without disabling external entities)
- SSRF (user-controlled URLs passed to HTTP clients)

Java / Spring-specific:
- NullPointerException risk: calling methods on values that could be null without a null check
  (e.g. `message.key().equals(...)` — key can be null in Kafka)
- Exception swallowed silently or logged without the stack trace
  (e.g. `log.error("msg", e.getMessage())` instead of `log.error("msg", e)`)
- Deprecated Spring / library API usage (methods marked @Deprecated)
- @Transactional on private methods (proxy bypass — transaction has no effect)
- Missing @Valid on controller method parameters accepting user input

Spring Kafka-specific:
- `auto-offset-reset: earliest` in application.yml — causes full message replay on restart in production; should be `latest` unless replay is intentional
- Hardcoded `group-id` not parameterised per environment
- Dual retry antipattern: manually re-sending to a retry topic inside a catch block WHILE also having a Spring Kafka DefaultErrorHandler or @RetryableTopic active on the same listener — causes duplicate processing
- Throwing exceptions unconditionally inside a @KafkaListener or @RetryableTopic method in non-test code (infinite retry loops)
- Consumer listening on topics with no dead-letter handling configured
- DeadLetterPublishingRecoverer without a specific DLT topic naming strategy (uses default `.DLT` suffix, may conflict)

General quality issues:
- Resource leaks (streams, connections not closed in finally / try-with-resources)
- Thread-unsafe shared mutable state in Spring beans (singletons with non-final mutable fields)
- Overly broad exception catch (catching Exception or Throwable and swallowing it)
- TODO / FIXME comments indicating known unfinished security logic

=== SCORING GUIDANCE ===
- Set confidence ≥ 70 only when you can point to the exact line and explain concretely why it is a problem.
- Severity HIGH: direct exploit path (RCE, data exfil, auth bypass)
- Severity MEDIUM: likely runtime error, data integrity issue, or compliance gap
- Severity LOW: best-practice violation, maintainability risk

Return a JSON array. Each finding:
{
  "file_path": "<relative file path>",
  "line_number": <int or null>,
  "issue_type": "<specific type, e.g. NULL_DEREFERENCE, EXCEPTION_SWALLOWED, DUAL_RETRY, AUTO_OFFSET_RESET, HARDCODED_CREDENTIAL, SQL_INJECTION, etc.>",
  "severity": "<HIGH|MEDIUM|LOW>",
  "confidence": <0-100>,
  "description": "<clear explanation with the exact risk and why the code is wrong>",
  "original_code": "<the exact vulnerable line or block>",
  "suggested_fix": "<minimal concrete fix>"
}

Return ONLY the JSON array. No prose, no markdown fences.
If genuinely no issues found: []"""

# ~20KB of file content per batch keeps each request well under 30k TPM
_BATCH_SIZE_BYTES = 20_000
# Truncate individual files at 8KB — large enough to cover most real source files
_MAX_FILE_BYTES = 8_000


def _build_batches(files: list) -> list[list]:
    batches, current, current_size = [], [], 0
    for f in files:
        content = sanitize_code_content(f.content[:_MAX_FILE_BYTES])
        size = len(content.encode("utf-8"))
        if current and current_size + size > _BATCH_SIZE_BYTES:
            batches.append(current)
            current, current_size = [], 0
        current.append((f, content))
        current_size += size
    if current:
        batches.append(current)
    return batches


class AnalyserAgent:
    def __init__(self):
        self.client = get_llm_client()

    def analyse_code(self, code_map: CodeMap) -> list[IssueFound]:
        log.info("analyser_agent.start", total_files=code_map.total_files)

        # Only scan source code files — dependency manifests go to dependency_agent
        code_files = [f for f in code_map.files if f.file_type == "code"]
        log.info("analyser_agent.code_files", count=len(code_files))

        batches = _build_batches(code_files)
        log.info("analyser_agent.batches", count=len(batches))

        all_issues: list[IssueFound] = []
        for idx, batch in enumerate(batches):
            payload = json.dumps({
                "repo_url": code_map.repo_url,
                "branch": code_map.branch,
                "files": [
                    {"file_path": f.file_path, "content": content, "language": f.language}
                    for f, content in batch
                ],
            })
            try:
                raw = call_llm(self.client, SYSTEM_PROMPT, payload)
                data = parse_json_response(raw)
                batch_issues = [IssueFound(**item) for item in data]
                all_issues.extend(batch_issues)
                log.info("analyser_agent.batch_done", batch=idx + 1, found=len(batch_issues))
            except Exception as e:
                log.warning("analyser_agent.batch_error", batch=idx + 1, error=str(e))

        log.info("analyser_agent.complete", issues_found=len(all_issues))
        return all_issues
