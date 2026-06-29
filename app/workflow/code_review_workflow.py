from datetime import timedelta
import asyncio
import structlog
from temporalio import workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    from app.activities.github_activities import read_repository, create_pull_request
    from app.activities.llm_activities import analyse_code, scan_dependencies, scan_vuln_patterns, review_finding, generate_fix
    from app.activities.notification_activities import (
        save_finding,
        update_run_status,
        send_analysis_complete_email,
        send_pr_raised_email,
    )

log = structlog.get_logger()

_RETRY_3X = RetryPolicy(maximum_attempts=3, initial_interval=timedelta(seconds=2), backoff_coefficient=2.0)
_RETRY_2X = RetryPolicy(maximum_attempts=2, initial_interval=timedelta(seconds=5), backoff_coefficient=2.0)
_RETRY_5X = RetryPolicy(maximum_attempts=5, initial_interval=timedelta(seconds=1), backoff_coefficient=2.0)
_NO_RETRY = RetryPolicy(maximum_attempts=1)


@workflow.defn
class CodeReviewWorkflow:

    @workflow.run
    async def run(self, run_id: str, repo_url: str, branch: str, trigger_type: str) -> dict:
        workflow.logger.info(f"workflow.start run_id={run_id} repo_url={repo_url}")

        await workflow.execute_activity(
            update_run_status,
            args=[run_id, "RUNNING"],
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=_RETRY_5X,
        )

        try:
            # ── Agent 1: Repository Reader ──────────────────────────────────
            code_map_dict = await workflow.execute_activity(
                read_repository,
                args=[repo_url, branch],
                schedule_to_close_timeout=timedelta(minutes=10),
                start_to_close_timeout=timedelta(minutes=8),
                retry_policy=_RETRY_3X,
            )

            # ── Agent 2a + 2b: Code Analyser & Dependency Scanner (parallel) ─
            code_issues_task = workflow.execute_activity(
                analyse_code,
                args=[code_map_dict],
                schedule_to_close_timeout=timedelta(minutes=15),
                start_to_close_timeout=timedelta(minutes=12),
                retry_policy=_RETRY_2X,
            )
            dep_issues_task = workflow.execute_activity(
                scan_dependencies,
                args=[code_map_dict],
                schedule_to_close_timeout=timedelta(minutes=10),
                start_to_close_timeout=timedelta(minutes=8),
                retry_policy=_RETRY_2X,
            )

            code_issues, dep_issues = await asyncio.gather(code_issues_task, dep_issues_task)

            # tag dependency findings so PR body can distinguish them
            for d in dep_issues:
                d.setdefault("issue_type", d.get("issue_type", "DEPENDENCY"))
                d["_source"] = "dependency"

            # ── Agent 2c: Vulnerability Pattern Scanner ─────────────────────
            # If vulnerable deps found, scan source code for actual exploitation patterns
            vuln_pattern_issues: list[dict] = []
            if dep_issues:
                vuln_pattern_issues = await workflow.execute_activity(
                    scan_vuln_patterns,
                    args=[code_map_dict, dep_issues],
                    schedule_to_close_timeout=timedelta(minutes=15),
                    start_to_close_timeout=timedelta(minutes=12),
                    retry_policy=_RETRY_2X,
                )
                for v in vuln_pattern_issues:
                    v["_source"] = "vuln_pattern"

            issues: list[dict] = code_issues + dep_issues + vuln_pattern_issues

            await workflow.execute_activity(
                update_run_status,
                args=[run_id, "RUNNING", {"total_issues_found": len(issues)}],
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=_RETRY_5X,
            )

            # ── Agent 3: Adversarial Critic (one call per issue) ────────────
            confirmed: list[dict] = []
            false_positives = 0
            files_content: dict[str, str] = {f["file_path"]: f["content"] for f in code_map_dict["files"]}

            for issue in issues:
                relevant_code = files_content.get(issue["file_path"], "")
                verdict_dict = await workflow.execute_activity(
                    review_finding,
                    args=[issue, relevant_code],
                    schedule_to_close_timeout=timedelta(minutes=5),
                    start_to_close_timeout=timedelta(minutes=4),
                    retry_policy=_RETRY_3X,
                )
                verdict = verdict_dict.get("verdict", "FALSE_POSITIVE")
                # NEEDS_MORE_CONTEXT → treat as CONFIRMED (critic couldn't disprove it)
                if verdict in ("CONFIRMED", "NEEDS_MORE_CONTEXT"):
                    confirmed.append({
                        **issue,
                        "verdict": verdict_dict,
                        "relevant_code": relevant_code,
                        "_needs_review": verdict == "NEEDS_MORE_CONTEXT",
                    })
                else:
                    false_positives += 1
                    await workflow.execute_activity(
                        save_finding,
                        args=[run_id, {
                            **issue,
                            "status": "FALSE_POSITIVE",
                            "critic_reasoning": verdict_dict.get("reasoning", ""),
                        }],
                        start_to_close_timeout=timedelta(minutes=1),
                        retry_policy=_RETRY_5X,
                    )

            await workflow.execute_activity(
                update_run_status,
                args=[run_id, "RUNNING", {"total_false_positives": false_positives}],
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=_RETRY_5X,
            )

            await workflow.execute_activity(
                send_analysis_complete_email,
                args=[run_id, len(issues), false_positives, repo_url],
                start_to_close_timeout=timedelta(minutes=1),
                retry_policy=_NO_RETRY,
            )

            # ── Agent 4: Code Fixer ──────────────────────────────────────────
            fixes: list[dict] = []
            skipped = 0

            # Track the most-recently-patched content per file so that when
            # multiple confirmed issues target the same file, each subsequent
            # fixer builds on top of the previous fix (not the original).
            current_file_content: dict[str, str] = {
                f["file_path"]: f["content"]
                for f in code_map_dict.get("files", [])
            }

            for item in confirmed:
                file_path = item.get("file_path", "")
                content_to_fix = current_file_content.get(file_path, item.get("relevant_code", ""))

                fix_dict = await workflow.execute_activity(
                    generate_fix,
                    args=[item, content_to_fix],
                    schedule_to_close_timeout=timedelta(minutes=5),
                    start_to_close_timeout=timedelta(minutes=4),
                    retry_policy=_RETRY_3X,
                )
                status = "FIXED" if fix_dict else "SKIPPED"
                if fix_dict:
                    enriched = {
                        **fix_dict,
                        "description": item.get("description"),
                        "confidence": item.get("confidence"),
                        "original_code": item.get("original_code"),
                        "suggested_fix": item.get("suggested_fix"),
                        "_source": item.get("_source", "code"),
                    }
                    fixes.append(enriched)
                    # Update so the next fixer for this file sees already-patched content
                    if file_path:
                        current_file_content[file_path] = fix_dict["fixed_code"]
                else:
                    skipped += 1

                await workflow.execute_activity(
                    save_finding,
                    args=[run_id, {
                        **item,
                        "status": status,
                        "critic_reasoning": item["verdict"]["reasoning"],
                        "fixed_code": fix_dict.get("fixed_code") if fix_dict else None,
                        "commit_message": fix_dict.get("commit_message") if fix_dict else None,
                    }],
                    start_to_close_timeout=timedelta(minutes=1),
                    retry_policy=_RETRY_5X,
                )

            pr_url = None
            pr_branch = None

            # ── Agent 5: PR Raiser ──────────────────────────────────────────
            if fixes:
                pr_url = await workflow.execute_activity(
                    create_pull_request,
                    args=[run_id, repo_url, fixes, branch],
                    schedule_to_close_timeout=timedelta(minutes=10),
                    start_to_close_timeout=timedelta(minutes=8),
                    retry_policy=_RETRY_3X,
                )
                pr_branch = f"code-review/ai-fixes-{run_id[:8]}"

            # ── Agent 6: Notifier ───────────────────────────────────────────
            if pr_url:
                await workflow.execute_activity(
                    send_pr_raised_email,
                    args=[run_id, pr_url, len(fixes), skipped],
                    start_to_close_timeout=timedelta(minutes=1),
                    retry_policy=_NO_RETRY,
                )

            final_extra = {
                "total_issues_fixed": len(fixes),
                "pr_url": pr_url,
                "pr_branch": pr_branch,
            }
            await workflow.execute_activity(
                update_run_status,
                args=[run_id, "COMPLETED", final_extra],
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=_RETRY_5X,
            )

            workflow.logger.info(
                f"workflow.complete run_id={run_id} issues_found={len(issues)} "
                f"dep_issues={len(dep_issues)} false_positives={false_positives} "
                f"fixes_applied={len(fixes)} pr_url={pr_url}"
            )
            return {"run_id": run_id, "status": "COMPLETED", "pr_url": pr_url}

        except Exception as e:
            workflow.logger.error(f"workflow.failed run_id={run_id} error={e}")
            await workflow.execute_activity(
                update_run_status,
                args=[run_id, "FAILED"],
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=_RETRY_5X,
            )
            raise
