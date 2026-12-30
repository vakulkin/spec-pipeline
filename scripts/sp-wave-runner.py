#!/usr/bin/env python3
"""Autonomous stateless wave runner for Spec Pipeline (executed via `run_workflow`)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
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
from _sp_session_hooks import load_model_registry, load_raw_model_limits  # noqa: E402

STAGE_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["done", "needs_user", "failed"]},
        "summary": {"type": "string"},
        "blocker": {"type": "string"},
        "changed_files": {"type": "array", "items": {"type": "string"}},
        "briefing": {
            "type": "object",
            "properties": {
                "what": {"type": "string"},
                "why": {"type": "string"},
                "approach": {"type": "string"},
                "nuances": {"type": "string"},
            },
        },
    },
    "required": ["status", "summary", "blocker", "changed_files"],
}
def resolve_strict_models(plugin_root: Path, run_args: dict[str, Any]) -> dict[str, str]:
    """Resolve worker/retry/sync models strictly from limits.models and limits.modelRegistry."""
    raw_dd = str(run_args.get("data_dir") or os.environ.get("PLUGIN_DATA", "")).strip()
    data_dir = Path(raw_dd) if raw_dd else None
    models = load_raw_model_limits(plugin_root, data_dir=data_dir)
    valid_names: frozenset[str] = load_model_registry(plugin_root, data_dir=data_dir)["validDisplayNames"]
    resolved: dict[str, str] = {}
    for key in ("worker", "retry", "sync"):
        arg_key = f"{key}_model"
        raw = run_args[arg_key] if (arg_key in run_args and run_args[arg_key] is not None) else models.get(key)
        val = raw.strip() if isinstance(raw, str) else ""
        if not val or val not in valid_names:
            raise ValueError(
                f"Invalid or missing limits.models.{key} ({raw!r}); configure a valid model name in config/guard-policy.json under limits.models / limits.modelRegistry."
            )
        resolved[key] = val
    return resolved


def group_stage_batches(stages: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group adjacent Parallel: safe stages with strictly disjoint targetFiles into concurrent batches."""
    batches: list[list[dict[str, Any]]] = []
    i = 0
    while i < len(stages):
        cur = stages[i]
        cur_files = set(cur.get("targetFiles") or [])
        if not cur.get("parallelSafe") or not cur_files:
            batches.append([cur])
            i += 1
            continue
        batch = [cur]
        used_files = set(cur_files)
        j = i + 1
        while j < len(stages):
            nxt = stages[j]
            nxt_files = set(nxt.get("targetFiles") or [])
            if not nxt.get("parallelSafe") or not nxt_files or not nxt_files.isdisjoint(used_files):
                break
            batch.append(nxt)
            used_files.update(nxt_files)
            j += 1
        batches.append(batch)
        i = j
    return batches


def _gate_failure_sig(gate_res: dict[str, Any]) -> tuple[str, str]:
    return (str(gate_res.get("failedCmd") or ""), str(gate_res.get("failedSegment") or ""))


def _safe_run_preflight(repo_root: Path, plugin_root: Path, stage_ids: list[str] | None = None) -> dict[str, Any] | None:
    pf_path = plugin_root / "scripts" / "sp-preflight.py"
    if not pf_path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("sp_preflight_mod", pf_path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.run_preflight(repo_root, plugin_root, stages=stage_ids)
    except Exception:
        return None


def _safe_tokens_used() -> dict[str, Any] | None:
    fn = globals().get("tokens_used")
    if not callable(fn):
        return None
    try:
        val = fn()
        return dict(val) if isinstance(val, dict) else None
    except Exception:
        return None


def _norm_fix_path(raw_path: str, repo_root: Path) -> str:
    s = str(raw_path).strip()
    if not s:
        return ""
    p = Path(s)
    rel = s
    if p.is_absolute():
        try:
            rel = p.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel = s
    return waves._norm_rel(rel)


def _fix_note(fix_res: dict[str, Any]) -> str:
    fix_b = fix_res.get("briefing") if isinstance(fix_res.get("briefing"), dict) else {}
    return str(fix_b.get("what") or fix_res.get("summary") or "").strip()


def _build_stage_briefing(
    stage: dict[str, Any],
    res: dict[str, Any],
    fix_results: list[dict[str, Any]] | dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw_b = res.get("briefing") if isinstance(res.get("briefing"), dict) else {}
    summary = str(res.get("summary") or "").strip()
    what = str(raw_b.get("what") or summary).strip()
    why = str(raw_b.get("why") or "").strip()
    approach = str(raw_b.get("approach") or "").strip()
    nuances = str(raw_b.get("nuances") or "").strip()
    changed = list(res.get("changed_files") or [])
    if isinstance(fix_results, dict):
        fixes = [fix_results]
    elif isinstance(fix_results, list):
        fixes = [fx for fx in fix_results if isinstance(fx, dict)]
    else:
        fixes = []
    for fix_res in fixes:
        note = _fix_note(fix_res)
        if note:
            nuances = f"{nuances} Retry fix: {note}".strip()
        for f in fix_res.get("changed_files") or []:
            if f not in changed:
                changed.append(f)
    return {
        "stage": stage["id"],
        "heading": stage["rawHeading"],
        "summary": summary,
        "what": what,
        "why": why,
        "approach": approach,
        "nuances": nuances,
        "changedFiles": changed,
    }


def _attribute_batch_fixes(
    batch: list[dict[str, Any]],
    batch_results: list[dict[str, Any]],
    fix_results: list[dict[str, Any]],
    repo_root: Path,
) -> tuple[list[list[dict[str, Any]]], list[dict[str, Any]]]:
    if not fix_results:
        return ([[] for _ in batch], [])
    if len(batch) == 1:
        return ([list(fix_results)], [])
    owned_sets = [
        {_norm_fix_path(p, repo_root) for p in (st.get("targetFiles") or []) if str(p).strip()}
        | {_norm_fix_path(p, repo_root) for p in (res.get("changed_files") or []) if str(p).strip()}
        for st, res in zip(batch, batch_results)
    ]
    per_stage_fixes: list[list[dict[str, Any]]] = [[] for _ in batch]
    unattributed_fixes: list[dict[str, Any]] = []
    for fx in fix_results:
        fix_files = list(
            dict.fromkeys(
                norm
                for p in (fx.get("changed_files") or [])
                if (norm := _norm_fix_path(p, repo_root))
            )
        )
        matched_any = False
        for idx, owned in enumerate(owned_sets):
            matched = [p for p in fix_files if p in owned]
            if matched:
                matched_any = True
                per_stage_fixes[idx].append({**fx, "changed_files": matched})
        unmatched = [p for p in fix_files if all(p not in owned for owned in owned_sets)]
        if not matched_any:
            unattributed_fixes.append({**fx, "changed_files": fix_files})
        elif unmatched:
            unattributed_fixes.append({**fx, "changed_files": unmatched})
    return (per_stage_fixes, unattributed_fixes)


def _build_batch_retry_briefing(batch_label: str, unattributed_fixes: list[dict[str, Any]]) -> dict[str, Any]:
    notes = [note for fx in unattributed_fixes if (note := _fix_note(fx))]
    summary = "; ".join(notes) if notes else "Batch-level retry fix"
    changed: list[str] = []
    for fx in unattributed_fixes:
        for f in fx.get("changed_files") or []:
            if f not in changed:
                changed.append(f)
    return {
        "stage": batch_label,
        "heading": f"Batch Retry ({batch_label})",
        "summary": summary,
        "what": summary,
        "why": "",
        "approach": "",
        "nuances": "Batch-level retry fix (unattributed across parallel stages).",
        "changedFiles": changed,
    }


def _format_briefing_log(sid: str, briefing: dict[str, Any]) -> str:
    parts: list[str] = []
    if briefing.get("what"):
        parts.append(str(briefing["what"]))
    if briefing.get("why"):
        parts.append(f"Why: {briefing['why']}")
    if briefing.get("approach"):
        parts.append(f"Approach: {briefing['approach']}")
    return f"BRIEFING {sid}: " + " | ".join(parts)


async def run_waves() -> None:
    raw_repo = args.get("repo_root") or (WORKSPACES[0] if WORKSPACES else ".")
    lock_root = Path(str(raw_repo)).resolve()
    ok, detail = waves.acquire_run_lock(lock_root)
    if not ok:
        log(f"HALT: {detail}")
        print(json.dumps({"completed": [], "haltedReason": "runner_locked", "haltedDetail": detail, "finalSyncRan": False, "tokensUsed": _safe_tokens_used()}, ensure_ascii=False))
        return
    max_tokens = max(0, int(args.get("max_tokens") or 0))
    max_seconds = max(0, int(args.get("max_seconds") or 0))
    wb = globals().get("with_budget")
    budget_exc = globals().get("BudgetExceeded")
    progress: dict[str, Any] = {"completed": [], "changedFiles": [], "commits": [], "stageBriefings": []}
    try:
        if (max_tokens > 0 or max_seconds > 0) and callable(wb):
            wb_kwargs: dict[str, Any] = {}
            if max_tokens > 0:
                wb_kwargs["max_tokens"] = max_tokens
            if max_seconds > 0:
                wb_kwargs["max_seconds"] = max_seconds
            try:
                await wb(lambda: _run_waves_locked(progress), **wb_kwargs)
            except BaseException as exc:
                if isinstance(budget_exc, type) and issubclass(budget_exc, BaseException) and isinstance(exc, budget_exc):
                    log(f"HALT: budget_exceeded ({exc})")
                    print(json.dumps({
                        "completed": progress["completed"],
                        "haltedReason": "budget_exceeded",
                        "haltedDetail": str(exc),
                        "changedFiles": progress["changedFiles"],
                        "commits": progress["commits"],
                        "stageBriefings": progress["stageBriefings"],
                        "finalSyncRan": False,
                        "tokensUsed": _safe_tokens_used(),
                    }, ensure_ascii=False))
                    return
                raise
        else:
            await _run_waves_locked(progress)
    finally:
        waves.release_run_lock(lock_root)


async def _run_waves_locked(progress: dict[str, Any] | None = None) -> None:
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
    try:
        model_cfg = resolve_strict_models(plugin_root, args)
    except ValueError as exc:
        log(f"HALT: invalid_model_config ({exc})")
        print(json.dumps({
            "completed": [],
            "haltedReason": "invalid_model_config",
            "haltedDetail": str(exc),
            "changedFiles": [],
            "commits": [],
            "stageBriefings": [],
            "finalSyncRan": False,
            "tokensUsed": _safe_tokens_used(),
        }, ensure_ascii=False, indent=2))
        return
    worker_model = model_cfg["worker"]
    retry_model = model_cfg["retry"]
    sync_model = model_cfg["sync"]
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

    strict_pf = bool(args.get("strict_preflight", False))
    preflight_report = _safe_run_preflight(repo_root, plugin_root, stage_ids=[s["id"] for s in stages])
    if preflight_report is None and strict_pf:
        log("HALT: preflight_error (sp-preflight.py unavailable or failed)")
        print(json.dumps({
            "completed": [],
            "haltedReason": "preflight_failed",
            "haltedDetail": "sp-preflight.py unavailable or failed",
            "changedFiles": [],
            "commits": [],
            "preflight": None,
            "finalSyncRan": False,
            "tokensUsed": _safe_tokens_used(),
        }, ensure_ascii=False, indent=2))
        return
    if preflight_report:
        if preflight_report["status"] == "READY":
            log("PreFlight: READY")
        else:
            log("PreFlight WARN: " + " | ".join(preflight_report.get("issues") or []))
            if strict_pf:
                print(json.dumps({
                    "completed": [],
                    "haltedReason": "preflight_failed",
                    "haltedDetail": "; ".join(preflight_report.get("issues") or []),
                    "changedFiles": [],
                    "commits": [],
                    "preflight": preflight_report,
                    "finalSyncRan": False,
                    "tokensUsed": _safe_tokens_used(),
                }, ensure_ascii=False, indent=2))
                return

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

    completed: list[str] = progress["completed"] if progress is not None else []
    unverified_e2e_stages: list[str] = []
    commits: list[dict[str, Any]] = progress["commits"] if progress is not None else []
    changed_all: list[str] = progress["changedFiles"] if progress is not None else []
    stage_briefings: list[dict[str, Any]] = progress["stageBriefings"] if progress is not None else []
    gate_timings: list[dict[str, Any]] = []
    retries_count = 0
    continuations_count = 0
    halted_reason: str | None = None
    halted_detail: str = ""

    def _normalize_agent_result(res: Any, role: str) -> dict[str, Any]:
        if isinstance(res, dict):
            return res
        return {
            "status": "failed",
            "summary": "",
            "blocker": f"{role} ended without calling finish",
            "changed_files": [],
        }

    async def _call_stage_agent(prompt: str, role: str, workspace: str, model: str) -> dict[str, Any]:
        try:
            res = await agent(
                prompt,
                schema=STAGE_RESULT_SCHEMA,
                role=role,
                type_name=worker_type,
                workspace=workspace,
                model=model,
            )
        except Exception as exc:
            return {
                "status": "failed",
                "summary": "",
                "blocker": f"{role} failed: {exc}",
                "changed_files": [],
            }
        return _normalize_agent_result(res, role)

    async def _run_stage_agent(st: dict[str, Any], workspace: str) -> dict[str, Any]:
        nonlocal continuations_count
        prompt = waves.build_stage_prompt(st, repo_root, plan_rel, fast_cmds, gate_cmds, plugin_root=plugin_root)
        res = await _call_stage_agent(prompt, f"Wave {st['id']}", workspace, worker_model)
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
            log(f"CONTINUE {st['id']} (#{cont}): budget exhausted, one continuation worker")
            for f in res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
            res = await _call_stage_agent(
                waves.build_continue_prompt(
                    st, repo_root, plan_rel, str(res.get("blocker")), fast_cmds, plugin_root=plugin_root
                ),
                f"Continue {st['id']}",
                workspace,
                worker_model,
            )
        return res

    async def _run_gate_with_retries(
        label: str, retry_stage: dict[str, Any]
    ) -> tuple[dict[str, Any], list[dict[str, Any]], str | None, str]:
        nonlocal retries_count
        gate_res = waves.run_deterministic_gate(repo_root, plugin_root, gate_cmds, timeout_sec=gate_timeout)
        for r in gate_res.get("results") or []:
            gate_timings.append({"stage": label, "cmd": r["cmd"], "elapsedSec": r.get("elapsedSec", 0.0), "passed": r["passed"]})
        attempt = 0
        progress_bonus_used = False
        fix_results: list[dict[str, Any]] = []
        prev_sig = _gate_failure_sig(gate_res)
        while not gate_res["passed"] and attempt < max_retries:
            attempt += 1
            retries_count += 1
            waves.heartbeat_run_lock(repo_root)
            failed_check = str(gate_res.get("failedSegment") or gate_res.get("failedCmd") or "gate")
            log(f"RETRY {label} (#{attempt}, model={retry_model}): failedCmd={failed_check}")
            retry_prompt = waves.build_retry_prompt(
                retry_stage, repo_root, plan_rel, failed_check, gate_res["errorTail"], plugin_root=plugin_root
            )
            fix_res = await _call_stage_agent(retry_prompt, f"Fix {label}", "inherit", retry_model)
            fix_results.append(fix_res)
            for f in fix_res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
            if fix_res.get("status") != "done":
                return gate_res, fix_results, f"{label}_retry_{fix_res.get('status', 'failed')}", str(
                    fix_res.get("blocker") or fix_res.get("summary") or "retry stopped"
                )
            gate_res = waves.run_deterministic_gate(repo_root, plugin_root, gate_cmds, timeout_sec=gate_timeout)
            for r in gate_res.get("results") or []:
                gate_timings.append({"stage": label, "cmd": r["cmd"], "elapsedSec": r.get("elapsedSec", 0.0), "passed": r["passed"]})
            if not gate_res["passed"]:
                new_sig = _gate_failure_sig(gate_res)
                if attempt >= max_retries and max_retries > 0 and not progress_bonus_used and new_sig != prev_sig:
                    progress_bonus_used = True
                    attempt -= 1
                    log(
                        f"RETRY-PROGRESS {label}: gate advanced ({prev_sig[1] or prev_sig[0]} -> "
                        f"{new_sig[1] or new_sig[0]}), granting 1 bonus retry"
                    )
                prev_sig = new_sig
        if not gate_res["passed"]:
            err_tail = str(gate_res.get("errorTail") or "")
            if len(err_tail) > 1400:
                err_tail = err_tail[:300] + "\n... (truncated) ...\n" + err_tail[-1050:]
            return gate_res, fix_results, f"{label}_gate_failed", f"failedCmd={gate_res['failedCmd']}\n{err_tail}"
        return gate_res, fix_results, None, ""

    for raw_batch in group_stage_batches(stages):
        batch: list[dict[str, Any]] = []
        for st in raw_batch:
            if waves.verify_stage_marked_done(plan_path, st["id"]):
                log(f"SKIP {st['id']}: already [x] in {plan_rel} (no duplicate run)")
            else:
                batch.append(st)
        if not batch:
            continue
        waves.heartbeat_run_lock(repo_root)
        for st in batch:
            stage_files = waves.count_stage_files(st["body"])
            if len(stage_files) > max_files and not allow_oversize:
                halted_reason = f"{st['id']}_stage_too_large"
                halted_detail = f"{len(stage_files)} files (> {max_files}): {', '.join(stage_files[:12])}. Re-split via /sp-plan or pass allow_oversize."
                log(f"HALT {st['id']}: {halted_detail}")
                break
        if halted_reason:
            break

        batch_ids = [s["id"] for s in batch]
        batch_label = "+".join(batch_ids)
        phase(batch_label)
        if len(batch) > 1:
            log(f"PARALLEL BATCH {batch_label}: launching {len(batch)} disjoint stages in workspace=share")
            par_fn = globals().get("parallel")
            if callable(par_fn):
                batch_results = list(await par_fn(batch, lambda st: _run_stage_agent(st, "share")))
            else:
                batch_results = list(await asyncio.gather(*(_run_stage_agent(st, "share") for st in batch)))
        else:
            batch_results = [await _run_stage_agent(batch[0], "inherit")]

        for st, res in zip(batch, batch_results):
            for f in res.get("changed_files") or []:
                if f not in changed_all:
                    changed_all.append(f)
        failed_pair = next(((st, res) for st, res in zip(batch, batch_results) if res.get("status") != "done"), None)
        if failed_pair is not None:
            f_st, f_res = failed_pair
            halted_reason = f"{f_st['id']}_{f_res.get('status', 'failed')}"
            halted_detail = str(f_res.get("blocker") or f_res.get("summary") or "agent stopped")
            log(f"HALT {f_st['id']}: status={f_res.get('status')} detail={halted_detail}")
            break

        retry_stage = batch[0] if len(batch) == 1 else {
            "id": batch_label,
            "rawHeading": " + ".join(s["rawHeading"] for s in batch),
            "body": "\n\n".join(s["body"] for s in batch),
        }
        _, fix_results, halted_reason, halted_detail = await _run_gate_with_retries(batch_label, retry_stage)
        if halted_reason:
            log(f"HALT {batch_label}: {halted_detail}")
            break

        def _record_briefing(sid: str, briefing: dict[str, Any]) -> None:
            stage_briefings.append(briefing)
            log(_format_briefing_log(sid, briefing))

        per_stage_fixes, unattributed_fixes = _attribute_batch_fixes(batch, batch_results, fix_results, repo_root)
        summaries: list[str] = []
        marked_any = False
        for (st, res), st_fixes in zip(zip(batch, batch_results), per_stage_fixes):
            sid = st["id"]
            summaries.append(str(res.get("summary") or ""))
            if gate_info["skippedE2e"] and waves.is_e2e_stage(st):
                unverified_e2e_stages.append(sid)
                _record_briefing(sid, _build_stage_briefing(st, res, st_fixes))
                log(
                    f"DEFERRED-E2E {sid}: non-E2E checks passed; left [ ] in {plan_rel} "
                    f"until E2E runs ({', '.join(gate_info['skippedE2e'])})"
                )
            else:
                waves.mark_stage_done(plan_path, sid)
                if not waves.verify_stage_marked_done(plan_path, sid):
                    halted_reason = f"{sid}_plan_mark_failed"
                    halted_detail = f"could not mark {sid} as [x] in {plan_rel} after Gate-Full passed"
                    log(f"HALT {sid}: {halted_detail}")
                    break
                marked_any = True
                log(f"AUTO-CHECK {sid}: deterministic gate passed; marked [x] in {plan_rel}")
                _record_briefing(sid, _build_stage_briefing(st, res, st_fixes))
                completed.append(sid)
        if halted_reason:
            break
        if unattributed_fixes:
            _record_briefing(batch_label, _build_batch_retry_briefing(batch_label, unattributed_fixes))
        commit_res = waves.maybe_wip_commit(repo_root, batch_label, "; ".join(s for s in summaries if s), auto_commit_mode)
        commits.append({"stage": batch_label, **commit_res})
        tag = "" if marked_any else " (E2E pending)"
        log(f"DONE {batch_label}{tag} | WIP-commit={commit_res['status']} ({commit_res.get('sha') or commit_res.get('reason', '')})")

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
            try:
                raw_sync = await agent(
                    sync_prompt,
                    schema={"type": "string"},
                    role="Final Sync Audit",
                    type_name="sp-cold-eyes",
                    workspace="inherit",
                    model=sync_model,
                )
            except Exception as exc:
                raw_sync = f"Final Sync error: {exc}"
            final_sync_report = raw_sync if isinstance(raw_sync, str) else ""
            final_sync_ran = True
            log(f"Final Sync complete ({len(final_sync_report)} chars)")

    tokens_info = _safe_tokens_used()
    if tokens_info and tokens_info.get("total_tokens"):
        log(f"Tokens used: total={tokens_info.get('total_tokens')} (in={tokens_info.get('input_tokens', 0)}, cache={tokens_info.get('cache_read_tokens', 0)}, out={tokens_info.get('output_tokens', 0)})")
    report = {
        "completed": completed,
        "haltedReason": halted_reason,
        "haltedDetail": halted_detail,
        "changedFiles": changed_all,
        "commits": commits,
        "stageBriefings": stage_briefings,
        "skippedE2e": gate_info["skippedE2e"],
        "unverifiedE2eStages": unverified_e2e_stages,
        "finalSyncRan": final_sync_ran,
        "finalSyncSkipped": final_sync_skipped,
        "finalSyncSummary": final_sync_report[:4200] if final_sync_report else "",
        "elapsedSec": round(time.monotonic() - run_t0, 3),
        "retries": retries_count,
        "continuations": continuations_count,
        "gateTimings": gate_timings,
        "preflight": preflight_report,
        "tokensUsed": tokens_info,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


await run_waves()
