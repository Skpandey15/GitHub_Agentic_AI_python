import json
import structlog
from app.agents.base import get_llm_client, call_llm, parse_json_response
from app.schemas.agents import CodeMap, IssueFound

log = structlog.get_logger()

SYSTEM_PROMPT = """You are a senior DevSecOps engineer specialising in software supply-chain security and license compliance.

Analyse the provided dependency manifest files (build.gradle, pom.xml, requirements.txt, package.json, etc.) for issues.

=== KNOWN CVE REFERENCE TABLE — flag ANY match as HIGH severity ===

Spring Boot / Spring Framework:
  - spring-boot-starter-parent < 2.7.18  → EOL, multiple CVEs including Spring4Shell
  - spring-boot ANY 2.x version          → CVE-2022-22965 (Spring4Shell RCE if Spring MVC used)
  - spring-boot ANY 2.x version          → CVE-2022-22963 (Spring Cloud Function RCE)
  - spring-framework < 5.3.34            → CVE-2024-22243, CVE-2024-22262 (URL parsing)
  - spring-security < 6.2.x              → CVE-2023-34034 (WebFlux bypass)

Log4j:
  - log4j-core 2.0 – 2.16.x             → CVE-2021-44228 (Log4Shell RCE) — CRITICAL
  - log4j-core 2.17.0                    → CVE-2021-44832 (RCE via config)
  - log4j 1.x ANY                        → CVE-2019-17571, EOL since 2015

Jackson:
  - jackson-databind < 2.14.x            → multiple deserialization CVEs

Apache Commons:
  - commons-collections < 3.2.2          → CVE-2015-6420 (deserialization RCE)
  - commons-text < 1.10.0                → CVE-2022-42889 (Text4Shell RCE)

Netty:
  - netty < 4.1.86                       → CVE-2022-41881, CVE-2022-41915

Tomcat (embedded):
  - tomcat < 9.0.70 or < 10.1.1         → CVE-2022-42252

Node / npm:
  - lodash < 4.17.21                     → CVE-2021-23337 (prototype pollution)
  - axios < 1.6.0                        → CVE-2023-45857 (CSRF)
  - express < 4.19.2                     → CVE-2024-29041

Python:
  - django < 4.2.x                       → multiple CVEs
  - pillow < 10.0.1                      → CVE-2023-44271

=== GRADLE MULTI-FILE ANALYSIS (CRITICAL) ===

When you see a build.gradle that uses variable interpolation like ${springBootVersion}, ${springKafkaVersion}:
  - The REAL version is defined in gradle.properties, NOT in build.gradle
  - You MUST find and read the gradle.properties file from the provided files
  - Report the vulnerability against gradle.properties with the actual version value
  - A build.gradle plugin block version (id 'org.springframework.boot' version '3.0.0') is SEPARATE
    from the dependency version (spring-boot-starter-web:${springBootVersion}) — BOTH must be checked
  - If gradle.properties has springBootVersion=2.6.6, that is the JAR version — flag it even if the
    plugin block shows 3.0.0
  - Common Gradle property files to look for: gradle.properties, versions.gradle, buildSrc/Versions.kt

=== ADDITIONAL CHECKS ===

EOL / Deprecated:
  - Java version 1.8 or 8 in pom.xml     → EOL for public updates since 2019, flag MEDIUM
  - Spring Boot 2.x parent               → EOL November 2023, no more security patches
  - Any library explicitly marked deprecated in its Maven metadata
  - PostgreSQL JDBC < 42.7.0             → CVE-2022-21724 (SQL injection via connection string), flag HIGH

SNAPSHOT / RC builds in production:
  - version containing SNAPSHOT, RC, M1, M2, alpha, beta → flag MEDIUM

Unpinned versions:
  - Gradle: version = "+" or "latest"   → flag MEDIUM
  - npm: "^x", "*", "latest"            → flag LOW-MEDIUM

Copyleft licenses used in closed-source context:
  - GPL, AGPL, LGPL dependencies        → flag MEDIUM

=== OUTPUT FORMAT ===
Return a JSON array. Each finding:
{
  "file_path": "<manifest file path>",
  "line_number": <int or null>,
  "issue_type": "<CVE|EOL|SNAPSHOT_BUILD|UNPINNED_VERSION|COPYLEFT|DEPRECATED>",
  "severity": "<HIGH|MEDIUM|LOW>",
  "confidence": <0-100>,
  "description": "<library name, current version, specific CVE if applicable, exact risk>",
  "original_code": "<the exact line from the manifest declaring this dependency>",
  "suggested_fix": "<minimum safe version or remediation step>"
}

Return ONLY the JSON array. No prose, no markdown fences.
If genuinely no issues found return: []"""

# Dependency files are usually small; one batch is fine, but cap at 15KB
_MAX_CONTENT_BYTES = 5_000
_BATCH_SIZE_BYTES = 15_000


class DependencyAgent:
    def __init__(self):
        self.client = get_llm_client()

    def scan_dependencies(self, code_map: CodeMap) -> list[IssueFound]:
        dep_files = [f for f in code_map.files if f.file_type == "dependency"]
        if not dep_files:
            log.info("dependency_agent.no_manifest_files")
            return []

        log.info("dependency_agent.start", manifest_files=len(dep_files))

        # batch manifests to stay under TPM limits
        batches, current, current_size = [], [], 0
        for f in dep_files:
            content = f.content[:_MAX_CONTENT_BYTES]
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
                "manifest_files": [
                    {"file_path": f.file_path, "content": content}
                    for f, content in batch
                ],
            })
            try:
                raw = call_llm(self.client, SYSTEM_PROMPT, payload)
                data = parse_json_response(raw)
                batch_issues = [IssueFound(**item) for item in data]
                all_issues.extend(batch_issues)
                log.info("dependency_agent.batch_done", batch=idx + 1, found=len(batch_issues))
            except Exception as e:
                log.warning("dependency_agent.batch_error", batch=idx + 1, error=str(e))

        log.info("dependency_agent.complete", issues_found=len(all_issues))
        return all_issues
