#!/usr/bin/env python3
"""Autonomous stateless wave runner for Spec Pipeline v4.1 (executed via `run_workflow`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

plugin_root = Path(
    str(args.get("plugin_root") or (Path.home() / ".gemini" / "config" / "plugins" / "spec-pipeline"))
).resolve()
scripts_dir = str(plugin_root / "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

import _sp_waves as waves  # noqa: E402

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
    auto_commit_mode = str(args.get("auto_commit") or "auto").strip().lower()
    run_final_sync = bool(args.get("run_final_sync", True))
    worker_type = str(args.get("worker_type") or "sp-wave-worker").strip() or "sp-wave-worker"
    worker_model = _resolve_model(args.get("worker_model"), "flash")
    sync_model = _resolve_model(args.get("sync_model"), "flash")
    max_files = max(1, int(args.get("max_files", 6)))
    allow_oversize = bool(args.get("allow_oversize", False))
    max_continuations = max(0, int(args.get("max_continuations", 1)))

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

    completed: list[str] = []
    commits: list[dict[str, Any]] = []
    changed_all: list[str] = []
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
        prompt = waves.build_stage_prompt(stage, repo_root, plan_rel, fast_cmds, gate_cmds)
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
            log(f"CONTINUE {sid} (#{cont}): budget exhausted, one continuation worker")
            for f in res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
            res = await agent(
                waves.build_continue_prompt(stage, repo_root, plan_rel, str(res.get("blocker")), fast_cmds),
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

        gate_res = waves.run_deterministic_gate(repo_root, plugin_root, gate_cmds)
        attempt = 0
        while not gate_res["passed"] and attempt < max_retries:
            attempt += 1
            log(f"RETRY {sid} (#{attempt}): failedCmd={gate_res['failedCmd']}")
            retry_prompt = waves.build_retry_prompt(
                stage, repo_root, plan_rel, gate_res["failedCmd"], gate_res["errorTail"]
            )
            fix_res = await agent(
                retry_prompt,
                schema=STAGE_RESULT_SCHEMA,
                role=f"Fix {sid}",
                type_name=worker_type,
                workspace="inherit",
                model=worker_model,
            )
            for f in fix_res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
            if fix_res.get("status") != "done":
                halted_reason = f"{sid}_retry_{fix_res.get('status', 'failed')}"
                halted_detail = str(fix_res.get("blocker") or fix_res.get("summary") or "retry stopped")
                break
            gate_res = waves.run_deterministic_gate(repo_root, plugin_root, gate_cmds)

        if halted_reason:
            log(f"HALT {sid}: {halted_detail}")
            break
        if not gate_res["passed"]:
            halted_reason = f"{sid}_gate_failed"
            halted_detail = f"failedCmd={gate_res['failedCmd']}\n{gate_res['errorTail'][:1000]}"
            log(f"HALT {sid}: {halted_detail}")
            break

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
        "finalSyncRan": final_sync_ran,
        "finalSyncSkipped": final_sync_skipped,
        "finalSyncSummary": final_sync_report[:2500] if final_sync_report else "",
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


await run_waves()
