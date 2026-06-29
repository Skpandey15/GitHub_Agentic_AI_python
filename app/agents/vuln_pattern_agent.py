import json
import structlog
from app.agents.base import get_llm_client, call_llm, parse_json_response
from app.schemas.agents import CodeMap, IssueFound

log = structlog.get_logger()

# Maps CVE / issue_type keywords to specific code patterns to hunt for
CVE_PATTERN_MAP = {
    "CVE-2022-22965": {
        "name": "Spring4Shell",
        "patterns": [
            "Look for @RequestMapping, @PostMapping, @GetMapping, @PutMapping controllers that bind request parameters directly to Java POJOs (data binding). Spring4Shell (CVE-2022-22965) allows RCE via classLoader manipulation through data binding. Flag any controller method that accepts a complex object as @ModelAttribute or via data binding without allowedFields/disallowedFields restrictions on WebDataBinder.",
            "Look for WebDataBinder or InitBinder usage — if disallowedFields does not include 'class.*', 'Class.*', '*.class.*', '*.Class.*' then it is vulnerable to CVE-2022-22965.",
        ]
    },
    "CVE-2022-22963": {
        "name": "Spring Cloud Function RCE",
        "patterns": [
            "Look for Spring Cloud Function usage — @Bean returning Function<>, Consumer<>, Supplier<> — if the spring-cloud-function-web module is present and request routing is used, flag it as potentially exploitable via CVE-2022-22963 SpEL injection through the spring.cloud.function.routing-expression header.",
        ]
    },
    "CVE-2021-44228": {
        "name": "Log4Shell",
        "patterns": [
            "Look for any logger.info(), logger.debug(), logger.error(), logger.warn(), log.info() etc. calls that include user-controlled input: request parameters, headers, path variables, request body fields, usernames, emails, or any external data. Log4Shell (CVE-2021-44228) allows RCE via JNDI lookup in log messages like ${jndi:ldap://...}. ANY logging of user input without sanitization is exploitable.",
            "Look for String.format or concatenation used directly inside log statements with user-supplied data.",
        ]
    },
    "CVE-2015-6420": {
        "name": "Commons Collections Deserialization",
        "patterns": [
            "Look for ObjectInputStream usage, readObject() calls, Java serialization (implements Serializable) in classes that accept external data. Flag any endpoint that deserializes data from HTTP request body, Kafka messages, or other external sources without validation. CVE-2015-6420 allows RCE via crafted serialized objects.",
        ]
    },
    "CVE-2022-42889": {
        "name": "Text4Shell",
        "patterns": [
            "Look for StringSubstitutor, StringLookup, or commons-text interpolation usage with untrusted input. CVE-2022-42889 allows RCE via ${script:javascript:...}, ${url:...}, ${dns:...} lookups when user input reaches interpolation.",
        ]
    },
    "EOL": {
        "name": "EOL Framework Patterns",
        "patterns": [
            "Look for deprecated Spring Security patterns: antMatchers() (removed in Spring 6), WebSecurityConfigurerAdapter (removed in Spring 6), authorizeRequests() (replaced by authorizeHttpRequests()). Flag these as they indicate the app cannot safely migrate to a patched Spring version without code changes.",
            "Look for javax.* imports (e.g. javax.servlet, javax.persistence) — these must be migrated to jakarta.* for Spring Boot 3.x compatibility. Flag all javax imports as migration blockers.",
        ]
    },
    "SNAPSHOT_BUILD": {
        "name": "SNAPSHOT in Production",
        "patterns": [
            "Look for any hardcoded version strings in code (not pom.xml) that reference SNAPSHOT, RC, alpha, or beta builds. Also flag any @Deprecated API usage that indicates reliance on removed functionality.",
        ]
    },
}

SYSTEM_PROMPT_TEMPLATE = """You are a senior application security engineer performing a targeted vulnerability pattern scan.

The dependency manifest for this project has confirmed the following vulnerable dependencies:
{dep_context}

Your task: Scan the provided source code files for SPECIFIC EXPLOITATION PATTERNS tied to these CVEs.
Do NOT report generic issues — only report patterns that are directly exploitable via the confirmed vulnerable dependencies above.

For each CVE, look for:
{pattern_instructions}

Return a JSON array of findings. Each finding must have this exact schema:
{{
  "file_path": "<relative file path>",
  "line_number": <int or null>,
  "issue_type": "<CVE-XXXX-XXXXX|specific pattern name>",
  "severity": "<HIGH|MEDIUM|LOW>",
  "confidence": <0-100>,
  "description": "<specific explanation: which CVE, which code pattern, how it is exploitable, what attacker can do>",
  "original_code": "<the exact vulnerable code snippet>",
  "suggested_fix": "<specific code-level fix, not just a version bump>"
}}

Return ONLY the JSON array. No prose, no markdown fences.
If no exploitable patterns found in the source code return: []"""

_MAX_FILE_BYTES = 4_000
_BATCH_SIZE_BYTES = 18_000


class VulnPatternAgent:
    def __init__(self):
        self.client = get_llm_client()

    def scan_patterns(self, code_map: CodeMap, dep_issues: list[IssueFound]) -> list[IssueFound]:
        if not dep_issues:
            log.info("vuln_pattern_agent.skipped_no_dep_issues")
            return []

        # build dep context string
        dep_context_lines = []
        for issue in dep_issues:
            cves = _extract_cves_from_text(issue.description + " " + issue.suggested_fix)
            cve_str = ", ".join(cves) if cves else issue.issue_type
            dep_context_lines.append(
                f"- {issue.original_code.strip()} → {cve_str}: {issue.description[:200]}"
            )
        dep_context = "\n".join(dep_context_lines)

        # gather relevant pattern instructions from CVE map
        pattern_instructions_lines = []
        full_text = " ".join(i.description + " " + i.suggested_fix for i in dep_issues)
        matched_any = False
        for key, info in CVE_PATTERN_MAP.items():
            if key.upper() in full_text.upper() or info["name"].lower() in full_text.lower():
                matched_any = True
                pattern_instructions_lines.append(f"\n**{info['name']} ({key}):**")
                for p in info["patterns"]:
                    pattern_instructions_lines.append(f"  - {p}")

        if not matched_any:
            # fall back: scan for generic dangerous patterns
            pattern_instructions_lines.append(
                "- Look for deserialization, JNDI lookups, SpEL expression evaluation with user input, "
                "unvalidated data binding, SQL string concatenation, and logging of user-controlled data."
            )

        pattern_instructions = "\n".join(pattern_instructions_lines)
        system_prompt = SYSTEM_PROMPT_TEMPLATE.format(
            dep_context=dep_context,
            pattern_instructions=pattern_instructions,
        )

        # only scan source code files (not dep manifests themselves)
        source_files = [f for f in code_map.files if f.file_type == "code"]
        if not source_files:
            log.info("vuln_pattern_agent.no_source_files")
            return []

        log.info("vuln_pattern_agent.start", source_files=len(source_files), dep_issues=len(dep_issues))

        # batch source files
        batches, current, current_size = [], [], 0
        for f in source_files:
            content = f.content[:_MAX_FILE_BYTES]
            size = len(content.encode("utf-8"))
            if current and current_size + size > _BATCH_SIZE_BYTES:
                batches.append(current)
                current, current_size = [], 0
            current.append((f, content))
            current_size += size
        if current:
            batches.append(current)

        all_issues: list[IssueFound] = []
        for idx, batch in enumerate(batches):
            payload = json.dumps({
                "repo_url": code_map.repo_url,
                "files": [
                    {"file_path": f.file_path, "content": content, "language": f.language}
                    for f, content in batch
                ],
            })
            try:
                raw = call_llm(self.client, system_prompt, payload)
                data = parse_json_response(raw)
                batch_issues = [IssueFound(**item) for item in data]
                all_issues.extend(batch_issues)
                log.info("vuln_pattern_agent.batch_done", batch=idx + 1, found=len(batch_issues))
            except Exception as e:
                log.warning("vuln_pattern_agent.batch_error", batch=idx + 1, error=str(e))

        log.info("vuln_pattern_agent.complete", issues_found=len(all_issues))
        return all_issues


def _extract_cves_from_text(text: str) -> list[str]:
    import re
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)))
