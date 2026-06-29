import re
import structlog
from github import Github, GithubException
from temporalio import activity

from app.config import settings
from app.schemas.agents import CodeMap, CodeFile

log = structlog.get_logger()

SUPPORTED_EXTENSIONS = {".py", ".js", ".ts", ".go", ".rb", ".php", ".cs", ".cpp", ".kt", ".rs", ".swift", ".java",
                        ".yml", ".yaml", ".properties", ".xml"}  # config files — scanned for misconfigs and secrets

# Build/dependency manifests matched by filename (no standard extension)
DEPENDENCY_FILENAMES = {
    "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "gradle.properties",                                # ← version variables for Gradle
    "pom.xml", "package.json", "package-lock.json", "yarn.lock",
    "requirements.txt", "Pipfile", "Pipfile.lock",
    "go.mod", "go.sum", "Cargo.toml", "Gemfile", "Gemfile.lock",
}


def _parse_repo_url(repo_url: str) -> tuple[str, str]:
    match = re.search(r"github\.com[/:](.+?)/(.+?)(?:\.git)?$", repo_url)
    if not match:
        raise ValueError(f"Cannot parse repo URL: {repo_url}")
    return match.group(1), match.group(2)


@activity.defn
async def read_repository(repo_url: str, branch: str) -> dict:
    log.info("activity.read_repository.start", repo_url=repo_url, branch=branch)
    g = Github(settings.github_token)

    try:
        owner, repo_name = _parse_repo_url(repo_url)
        repo = g.get_repo(f"{owner}/{repo_name}")
    except GithubException as e:
        raise RuntimeError(f"GitHub API error {e.status}: {e.data}") from e

    try:
        resolved_branch = branch
        sha = repo.get_branch(branch).commit.sha
    except GithubException:
        resolved_branch = repo.default_branch
        sha = repo.get_branch(resolved_branch).commit.sha
        log.info("activity.read_repository.branch_fallback", requested=branch, using=resolved_branch)
    tree = repo.get_git_tree(sha, recursive=True)
    files: list[CodeFile] = []
    max_size_bytes = settings.max_file_size_kb * 1024

    for item in tree.tree:
        if item.type != "blob":
            continue
        filename = item.path.split("/")[-1]
        is_code = any(item.path.endswith(ext) for ext in SUPPORTED_EXTENSIONS)
        is_dep = filename in DEPENDENCY_FILENAMES
        if not is_code and not is_dep:
            continue
        if len(files) >= settings.max_files_per_run:
            log.warning("activity.read_repository.file_limit_reached", limit=settings.max_files_per_run)
            break

        try:
            blob = repo.get_git_blob(item.sha)
            import base64
            content_bytes = base64.b64decode(blob.content)
            if len(content_bytes) > max_size_bytes:
                log.debug("activity.read_repository.file_skipped_size", path=item.path)
                continue
            content = content_bytes.decode("utf-8", errors="replace")
        except Exception:
            continue

        ext = "." + item.path.rsplit(".", 1)[-1] if "." in item.path else ""
        files.append(CodeFile(
            file_path=item.path,
            content=content,
            language=ext.lstrip("."),
            size_bytes=len(content_bytes),
            file_type="dependency" if is_dep else "code",
        ))

    detected_language = files[0].language if files else "unknown"
    code_map = CodeMap(
        repo_url=repo_url,
        branch=resolved_branch,
        detected_language=detected_language,
        detected_framework="unknown",
        files=files,
        total_files=len(files),
    )

    log.info("activity.read_repository.complete", files_read=len(files))
    return code_map.model_dump()


@activity.defn
async def create_pull_request(run_id: str, repo_url: str, fixes: list[dict], base_branch: str) -> str:
    log.info("activity.create_pull_request.start", run_id=run_id, fixes=len(fixes))
    g = Github(settings.github_token)
    owner, repo_name = _parse_repo_url(repo_url)
    repo = g.get_repo(f"{owner}/{repo_name}")

    branch_name = f"code-review/ai-fixes-{run_id[:8]}"
    try:
        base_ref = repo.get_branch(base_branch)
    except GithubException:
        base_branch = repo.default_branch
        base_ref = repo.get_branch(base_branch)
        log.info("activity.create_pull_request.branch_fallback", using=base_branch)
    repo.create_git_ref(ref=f"refs/heads/{branch_name}", sha=base_ref.commit.sha)

    for fix in fixes:
        try:
            existing = repo.get_contents(fix["file_path"], ref=branch_name)
            repo.update_file(
                path=fix["file_path"],
                message=fix["commit_message"],
                content=fix["fixed_code"],
                sha=existing.sha,
                branch=branch_name,
            )
        except Exception as e:
            log.warning("activity.create_pull_request.commit_failed", file=fix["file_path"], error=str(e))

    pr_body = _build_pr_body(fixes)
    pr = repo.create_pull(
        title=f"[AI Review] {len(fixes)} security and quality fixes — {repo_name}",
        body=pr_body,
        head=branch_name,
        base=base_branch,
    )

    log.info("activity.create_pull_request.complete", pr_url=pr.html_url)
    return pr.html_url


def _extract_cves(text: str) -> list[str]:
    """Extract CVE IDs from any text and return as sorted unique list."""
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)))


def _cve_links(cves: list[str]) -> str:
    """Render CVE IDs as clickable NVD links."""
    if not cves:
        return "_none identified_"
    return " &nbsp; ".join(
        f"[{c}](https://nvd.nist.gov/vuln/detail/{c})" for c in cves
    )


def _cvss_badge(severity: str) -> str:
    cvss = {"HIGH": "CVSS 7.0–10.0", "MEDIUM": "CVSS 4.0–6.9", "LOW": "CVSS 0.1–3.9"}
    return cvss.get(severity, "")


def _build_pr_body(fixes: list[dict]) -> str:
    severity_emoji = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}

    # collect all CVEs across all fixes for the header banner
    all_cves = []
    for f in fixes:
        all_cves.extend(_extract_cves(f.get("description", "") + " " + f.get("suggested_fix", "")))
    all_cves = sorted(set(all_cves))

    cve_banner = ""
    if all_cves:
        cve_links = " &nbsp;•&nbsp; ".join(
            f"[{c}](https://nvd.nist.gov/vuln/detail/{c})" for c in all_cves
        )
        cve_banner = f"\n> 🔗 **CVEs addressed in this PR:** {cve_links}\n"

    summary_rows = "\n".join(
        f"| `{f['file_path']}` "
        f"| {f.get('issue_type', 'security')} "
        f"| {severity_emoji.get(f.get('severity','HIGH'), '')} {f.get('severity','HIGH')} ({_cvss_badge(f.get('severity','HIGH'))}) "
        f"| {f.get('confidence', '?')}% "
        f"| {_cve_links(_extract_cves(f.get('description','') + ' ' + f.get('suggested_fix','')))} |"
        for f in fixes
    )

    details = ""
    for i, f in enumerate(fixes, 1):
        sev = f.get("severity", "HIGH")
        emoji = severity_emoji.get(sev, "")
        original = f.get("original_code") or "_not captured_"
        explanation = f.get("explanation") or "_see diff_"
        description = f.get("description") or ""
        suggested = f.get("suggested_fix") or "_applied in diff_"
        src = f.get("_source", "code")
        source_tag = {"dependency": "📦 Dependency Manifest", "vuln_pattern": "🎯 CVE Exploitation Pattern"}.get(src, "💻 Source Code")

        cves = _extract_cves(description + " " + suggested)
        cve_section = ""
        if cves:
            cve_rows = "\n".join(
                f"| [{c}](https://nvd.nist.gov/vuln/detail/{c}) "
                f"| [NIST NVD](https://nvd.nist.gov/vuln/detail/{c}) "
                f"| [GitHub Advisory](https://github.com/advisories?query={c}) |"
                for c in cves
            )
            cve_section = f"""
#### CVE References

| CVE ID | NVD Detail | Advisory |
|--------|-----------|----------|
{cve_rows}
"""

        details += f"""
---

### Fix {i} — {emoji} {f.get('issue_type', 'Security Issue')} in `{f['file_path']}`

> {source_tag} &nbsp;|&nbsp; **Severity:** {sev} ({_cvss_badge(sev)}) &nbsp;|&nbsp; **Confidence:** {f.get('confidence', '?')}%

**Commit:** `{f.get('commit_message', '')}`
{cve_section}
#### Why this is an issue

{description}

#### Vulnerable / affected declaration

```
{original[:1000]}
```

#### What was changed

{explanation}

#### Recommended remediation

{suggested}
"""

    return f"""## AI Code Review — Security & Compliance Fixes

This PR was automatically generated by the **Multi-Agent GitHub Review** system (6-agent pipeline).
Each finding was independently verified by an adversarial Critic agent before any fix was applied.
{cve_banner}
---

### Summary

| File | Issue Type | Severity (CVSS) | Confidence | CVEs |
|------|-----------|-----------------|------------|------|
{summary_rows}
{details}
---

> ⚠️ **Human review required** — inspect all diffs carefully before merging.
> This system never auto-merges. All CVE links open the official NIST NVD entry.
"""
