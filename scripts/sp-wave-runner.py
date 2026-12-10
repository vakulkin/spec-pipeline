#!/usr/bin/env python3
"""Autonomous stateless wave runner for Spec Pipeline (executed via `run_workflow`)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

plugin_root = Path(
    str(args.get("plugin_root") or (Path.home() / ".gemini" / "config" / "plugins" / "spec-pipeline"))
).resolve()
scripts_dir = str(plugin_root / "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

import _sp_waves as waves  # noqa: E402
from _sp_common import list_prod_files  # noqa: E402

STAGE_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["done", "needs_user", "failed"]},
        "summary": {"type": "string"},
        "blocker": {"type": "string"},
        "changed_files": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["status", "summary", "blocker", "changed_files"],
}
VALID_MODELS = {"inherit", "pro", "flash", "flash_lite"}


def _resolve_model(raw: Any, default: str) -> str:
    val = str(raw or "").strip().lower()
    return val if val in VALID_MODELS else default


def _gate_failure_sig(gate_res: dict[str, Any]) -> tuple[str, str]:
    return (str(gate_res.get("failedCmd") or ""), str(gate_res.get("failedSegment") or ""))


async def run_waves() -> None:
    raw_repo = args.get("repo_root") or (WORKSPACES[0] if WORKSPACES else ".")
    lock_root = Path(str(raw_repo)).resolve()
    ok, detail = waves.acquire_run_lock(lock_root)
    if not ok:
        log(f"HALT: {detail}")
        print(json.dumps({"completed": [], "haltedReason": "runner_locked", "haltedDetail": detail, "finalSyncRan": False}, ensure_ascii=False))
        return
    try:
        await _run_waves_locked()
    finally:
        waves.release_run_lock(lock_root)


async def _run_waves_locked() -> None:
    run_t0 = time.monotonic()
    phase("Init & Plan Scan")
    raw_repo = args.get("repo_root") or (WORKSPACES[0] if WORKSPACES else ".")
    repo_root = Path(str(raw_repo)).resolve()
    plan_rel = str(args.get("plan_path") or "docs/PLAN.md")
    plan_path = repo_root / plan_rel

    raw_only = args.get("stages")
    if isinstance(raw_only, str):
        only_stages = [s.strip() for s in raw_only.split(",") if s.strip()]
    elif isinstance(raw_only, list):
        only_stages = [str(s) for s in raw_only if str(s).strip()]
    else:
        only_stages = None

    max_stages = max(1, int(args.get("max_stages", 12)))
    max_retries = max(0, int(args.get("max_retries", 1)))
    gate_timeout = max(10, int(args.get("gate_timeout", 120)))
    auto_commit_mode = str(args.get("auto_commit") or "auto").strip().lower()
    run_final_sync = bool(args.get("run_final_sync", True))
    worker_type = str(args.get("worker_type") or "sp-wave-worker").strip() or "sp-wave-worker"
    worker_model = _resolve_model(args.get("worker_model"), "flash")
    retry_model = _resolve_model(args.get("retry_model"), "pro" if worker_model == "flash" else worker_model)
    sync_model = _resolve_model(args.get("sync_model"), "flash")
    max_files = max(1, int(args.get("max_files", 6)))
    allow_oversize = bool(args.get("allow_oversize", False))
    max_continuations = max(0, int(args.get("max_continuations", 1)))
    allow_no_gate = bool(args.get("allow_no_gate", False))

    stages = waves.parse_plan_stages(plan_path, only_stages)[:max_stages]
    if not stages:
        log(f"No pending [ ] stages found in {plan_rel}")
        print(json.dumps({"completed": [], "haltedReason": "no_pending_stages", "finalSyncRan": False}, ensure_ascii=False))
        return

    gate_info = waves.detect_gate_commands(repo_root)
    raw_override = args.get("gate_full")
    gate_cmds = [str(c) for c in raw_override] if isinstance(raw_override, list) else list(gate_info["full"])
    fast_cmds = list(gate_info["fast"])
    git_info = waves.inspect_git_state(repo_root)
    unrelated_dirty = waves.unrelated_dirty_paths(git_info, plan_rel)
    if auto_commit_mode == "auto" and git_info["isGit"] and unrelated_dirty:
        log(
            "WARNING: Pre-existing dirty working tree detected; disabling auto WIP commits for this run "
            f"to avoid sweeping unrelated edits ({', '.join(unrelated_dirty[:5])})"
        )
        auto_commit_mode = "off"
    start_sha = waves.git_head_sha(repo_root) or (waves.GIT_EMPTY_TREE if git_info["isGit"] else "")

    log(
        f"Repo={repo_root.name} | Pending={len(stages)} | Worker={worker_type}({worker_model}) | "
        f"SyncModel={sync_model} | GateSource={gate_info['source']} | Git={git_info['branch'] or 'no-git'} (dirty={git_info['dirtyCount']})"
    )
    if gate_info["skippedE2e"]:
        log(f"Deferred E2E to /sp-ship: {', '.join(gate_info['skippedE2e'])}")

    if not gate_cmds and not allow_no_gate:
        prod_files = list_prod_files(repo_root)
        if prod_files:
            halted_detail = (
                f"No gate command detected but the repo has {len(prod_files)} production code file(s) "
                f"(e.g. {', '.join(rel for rel, _ in prod_files[:3])}); a stage would be auto-checked [x] with zero code checks. "
                "Add a `Gate-Full:` line to AGENTS.md, add package.json/composer.json scripts, pass `gate_full=[...]`, "
                "or pass `allow_no_gate=True` to accept sp-verify.py only."
            )
            log(f"HALT: {halted_detail}")
            print(json.dumps({
                "completed": [], "haltedReason": "no_gate_configured", "haltedDetail": halted_detail,
                "changedFiles": [], "commits": [], "skippedE2e": gate_info["skippedE2e"],
                "finalSyncRan": False, "finalSyncSkipped": "", "finalSyncSummary": "",
            }, ensure_ascii=False, indent=2))
            return

    completed: list[str] = []
    unverified_e2e_stages: list[str] = []
    commits: list[dict[str, Any]] = []
    changed_all: list[str] = []
    gate_timings: list[dict[str, Any]] = []
    retries_count = 0
    continuations_count = 0
    halted_reason: str | None = None
    halted_detail: str = ""

    for stage in stages:
        sid = stage["id"]
        waves.heartbeat_run_lock(repo_root)
        if waves.verify_stage_marked_done(plan_path, sid):
            log(f"SKIP {sid}: already [x] in {plan_rel} (no duplicate run)")
            continue
        stage_files = waves.count_stage_files(stage["body"])
        if len(stage_files) > max_files and not allow_oversize:
            halted_reason = f"{sid}_stage_too_large"
            halted_detail = f"{len(stage_files)} files (> {max_files}): {', '.join(stage_files[:12])}. Re-split via /sp-plan or pass allow_oversize."
            log(f"HALT {sid}: {halted_detail}")
            break
        phase(sid)
        prompt = waves.build_stage_prompt(stage, repo_root, plan_rel, fast_cmds, gate_cmds, plugin_root=plugin_root)
        res = await agent(
            prompt,
            schema=STAGE_RESULT_SCHEMA,
            role=f"Wave {sid}",
            type_name=worker_type,
            workspace="inherit",
            model=worker_model,
        )
        cont = 0
        waves.heartbeat_run_lock(repo_root)
        while (
            res.get("status") == "needs_user"
            and str(res.get("blocker") or "").startswith(waves.BUDGET_PREFIX)
            and cont < max_continuations
        ):
            cont += 1
            continuations_count += 1
            waves.heartbeat_run_lock(repo_root)
            log(f"CONTINUE {sid} (#{cont}): budget exhausted, one continuation worker")
            for f in res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
            res = await agent(
                waves.build_continue_prompt(
                    stage, repo_root, plan_rel, str(res.get("blocker")), fast_cmds, plugin_root=plugin_root
                ),
                schema=STAGE_RESULT_SCHEMA,
                role=f"Continue {sid}",
                type_name=worker_type,
                workspace="inherit",
                model=worker_model,
            )

        for f in res.get("changed_files") or []:
            if f not in changed_all:
                changed_all.append(f)

        if res.get("status") != "done":
            halted_reason = f"{sid}_{res.get('status', 'failed')}"
            halted_detail = str(res.get("blocker") or res.get("summary") or "agent stopped")
            log(f"HALT {sid}: status={res.get('status')} detail={halted_detail}")
            break

        gate_res = waves.run_deterministic_gate(repo_root, plugin_root, gate_cmds, timeout_sec=gate_timeout)
        for r in gate_res.get("results") or []:
            gate_timings.append({"stage": sid, "cmd": r["cmd"], "elapsedSec": r.get("elapsedSec", 0.0), "passed": r["passed"]})
        attempt = 0
        progress_bonus_used = False
        prev_sig = _gate_failure_sig(gate_res)
        while not gate_res["passed"] and attempt < max_retries:
            attempt += 1
            retries_count += 1
            waves.heartbeat_run_lock(repo_root)
            failed_check = str(gate_res.get("failedSegment") or gate_res.get("failedCmd") or "gate")
            log(f"RETRY {sid} (#{attempt}, model={retry_model}): failedCmd={failed_check}")
            retry_prompt = waves.build_retry_prompt(
                stage, repo_root, plan_rel, failed_check, gate_res["errorTail"], plugin_root=plugin_root
            )
            fix_res = await agent(
                retry_prompt,
                schema=STAGE_RESULT_SCHEMA,
                role=f"Fix {sid}",
                type_name=worker_type,
                workspace="inherit",
                model=retry_model,
            )
            for f in fix_res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
            if fix_res.get("status") != "done":
                halted_reason = f"{sid}_retry_{fix_res.get('status', 'failed')}"
                halted_detail = str(fix_res.get("blocker") or fix_res.get("summary") or "retry stopped")
                break
            gate_res = waves.run_deterministic_gate(repo_root, plugin_root, gate_cmds, timeout_sec=gate_timeout)
            for r in gate_res.get("results") or []:
                gate_timings.append({"stage": sid, "cmd": r["cmd"], "elapsedSec": r.get("elapsedSec", 0.0), "passed": r["passed"]})
            if not gate_res["passed"]:
                new_sig = _gate_failure_sig(gate_res)
                if attempt >= max_retries and max_retries > 0 and not progress_bonus_used and new_sig != prev_sig:
                    progress_bonus_used = True
                    attempt -= 1
                    log(
                        f"RETRY-PROGRESS {sid}: gate advanced ({prev_sig[1] or prev_sig[0]} -> "
                        f"{new_sig[1] or new_sig[0]}), granting 1 bonus retry"
                    )
                prev_sig = new_sig

        if halted_reason:
            log(f"HALT {sid}: {halted_detail}")
            break
        if not gate_res["passed"]:
            halted_reason = f"{sid}_gate_failed"
            err_tail = str(gate_res.get("errorTail") or "")
            if len(err_tail) > 1400:
                err_tail = err_tail[:300] + "\n... (truncated) ...\n" + err_tail[-1050:]
            halted_detail = f"failedCmd={gate_res['failedCmd']}\n{err_tail}"
            log(f"HALT {sid}: {halted_detail}")
            break

        if gate_info["skippedE2e"] and waves.is_e2e_stage(stage):
            unverified_e2e_stages.append(sid)
            log(
                f"DEFERRED-E2E {sid}: non-E2E checks passed; left [ ] in {plan_rel} "
                f"until E2E runs ({', '.join(gate_info['skippedE2e'])})"
            )
            commit_res = waves.maybe_wip_commit(repo_root, sid, str(res.get("summary") or ""), auto_commit_mode)
            commits.append({"stage": sid, **commit_res})
            log(f"DONE {sid} (E2E pending) | WIP-commit={commit_res['status']} ({commit_res.get('sha') or commit_res.get('reason', '')})")
        else:
            waves.mark_stage_done(plan_path, sid)
            if not waves.verify_stage_marked_done(plan_path, sid):
                halted_reason = f"{sid}_plan_mark_failed"
                halted_detail = f"could not mark {sid} as [x] in {plan_rel} after Gate-Full passed"
                log(f"HALT {sid}: {halted_detail}")
                break
            log(f"AUTO-CHECK {sid}: deterministic gate passed; marked [x] in {plan_rel}")

            commit_res = waves.maybe_wip_commit(repo_root, sid, str(res.get("summary") or ""), auto_commit_mode)
            commits.append({"stage": sid, **commit_res})
            completed.append(sid)
            log(f"DONE {sid} | WIP-commit={commit_res['status']} ({commit_res.get('sha') or commit_res.get('reason', '')})")

    final_sync_report = ""
    final_sync_ran = False
    final_sync_skipped = ""
    if halted_reason is None and run_final_sync:
        waves.heartbeat_run_lock(repo_root)
        scoped_changed = waves.collect_changed_files(repo_root, changed_all, base_sha=start_sha)
        changed_lines = waves.count_changed_lines(repo_root, start_sha, scoped_changed)
        if not args.get("force_final_sync") and len(scoped_changed) <= 2 and changed_lines < 80:
            final_sync_skipped = f"tiny delta ({len(scoped_changed)} files, {changed_lines} lines)"
            log(f"SKIP Final Sync: {final_sync_skipped}")
        else:
            phase("Final Read-Only /sp-sync")
            prescan = waves.run_final_prescan(repo_root, plugin_root, scoped_changed, start_sha)
            sync_prompt = waves.build_final_sync_prompt(repo_root, plugin_root, prescan, scoped_changed, start_sha)
            final_sync_report = await agent(
                sync_prompt,
                schema={"type": "string"},
                role="Final Sync Audit",
                type_name="sp-cold-eyes",
                workspace="inherit",
                model=sync_model,
            )
            final_sync_ran = True
            log(f"Final Sync complete ({len(final_sync_report)} chars)")

    report = {
        "completed": completed,
        "haltedReason": halted_reason,
        "haltedDetail": halted_detail,
        "changedFiles": changed_all,
        "commits": commits,
        "skippedE2e": gate_info["skippedE2e"],
        "unverifiedE2eStages": unverified_e2e_stages,
        "finalSyncRan": final_sync_ran,
        "finalSyncSkipped": final_sync_skipped,
        "finalSyncSummary": final_sync_report[:4200] if final_sync_report else "",
        "elapsedSec": round(time.monotonic() - run_t0, 3),
        "retries": retries_count,
        "continuations": continuations_count,
        "gateTimings": gate_timings,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


await run_waves()
