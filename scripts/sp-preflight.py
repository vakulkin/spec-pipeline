#!/usr/bin/env python3
"""Deterministic read-only Pre-Flight readiness checker (MCPs, memory/gates, required files, git)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import list_prod_files, resolve_repo_root  # noqa: E402
from _sp_harness_audit import detect_unused_heavy_plugins  # noqa: E402
from _sp_session_hooks import (  # noqa: E402
    DEFAULT_GLOBAL_MCP_ALLOWLIST,
    DEFAULT_SESSION_LIMITS,
    check_global_mcp_guard,
    evaluate_mcp_status,
    extract_stage_mcps,
    format_mcp_notice,
    merge_session_policy_limits,
    parse_declared_mcp_plugins,
    parse_declared_required_files,
    safe_required_file_exists,
)
import _sp_waves as waves  # noqa: E402


def _data_dir() -> Path:
    raw = os.environ.get("PLUGIN_DATA", "").strip()
    return Path(raw) if raw else (Path.home() / ".gemini" / "antigravity" / "sp-data")


def _load_guard_policy(plugin_root: Path) -> dict[str, Any]:
    limits: dict[str, Any] = {
        k: list(v) if isinstance(v, list) else v for k, v in DEFAULT_SESSION_LIMITS.items()
    }
    for cfg_path in (plugin_root / "config" / "guard-policy.json", _data_dir() / "guard-policy.json"):
        if not cfg_path.is_file():
            continue
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("limits"), dict):
                merge_session_policy_limits(loaded["limits"], limits)
        except (OSError, ValueError):
            continue
    return {"limits": limits}


def _collect_stage_mcps(plan_path: Path, stage_id: str, stage_ids: list[str] | None = None) -> list[str]:
    targets = [stage_id] if stage_id else list(stage_ids or [])
    found: list[str] = []
    seen: set[str] = set()
    for tid in targets:
        for slug in extract_stage_mcps(plan_path, tid):
            if slug not in seen:
                seen.add(slug)
                found.append(slug)
    return found


def run_preflight(
    repo_root: Path,
    plugin_root: Path,
    policy: dict[str, Any] | None = None,
    stage: str = "",
    stages: list[str] | None = None,
) -> dict[str, Any]:
    """Run read-only readiness checks without reading secret file contents."""
    eff_policy = policy if isinstance(policy, dict) else _load_guard_policy(plugin_root)
    limits = eff_policy.get("limits") or {}
    allowlist = {
        str(x).strip().lower()
        for x in (limits.get("globalMcpAllowlist") or DEFAULT_GLOBAL_MCP_ALLOWLIST)
        if isinstance(x, str) and x.strip()
    }

    agents_md = repo_root / "AGENTS.md"
    plan_path = repo_root / "docs" / "PLAN.md"
    has_agents = agents_md.is_file()

    declared_mcps: list[str] = []
    seen_mcp: set[str] = set()
    for slug in parse_declared_mcp_plugins(agents_md) + _collect_stage_mcps(plan_path, stage, stages):
        if slug not in seen_mcp:
            seen_mcp.add(slug)
            declared_mcps.append(slug)

    to_enable, to_disable = (
        evaluate_mcp_status(declared_mcps, plugin_root, allowlist) if declared_mcps else ([], [])
    )

    gate_info = waves.detect_gate_commands(repo_root)
    has_fast = bool(gate_info.get("fast"))
    has_full = bool(gate_info.get("full"))
    has_prod_code = bool(list_prod_files(repo_root))
    pending_stages = len(waves.parse_plan_stages(plan_path)) if plan_path.is_file() else 0

    required_files = parse_declared_required_files(agents_md)
    missing_files = [rel for rel in required_files if not safe_required_file_exists(repo_root, rel)]

    git_info = waves.inspect_git_state(repo_root)
    branch = str(git_info.get("branch") or "")
    dirty_count = int(git_info.get("dirtyCount") or 0)
    on_protected = branch in ("main", "master")
    auto_commit_off = waves.is_autopilot_commit_disabled(repo_root)

    issues: list[str] = []
    if to_enable or to_disable:
        issues.append("MCP: " + format_mcp_notice(to_enable, to_disable))
    if has_prod_code and not has_agents:
        issues.append("AGENTS.md missing (run /sp-discover or /sp-plan to bootstrap)")
    if has_prod_code and not has_full:
        issues.append("Gate-Full missing (autopilot /sp-build all will halt until Gate-Full is configured)")
    if missing_files:
        issues.append("Required-Files missing: " + ", ".join(missing_files))

    global_guard = check_global_mcp_guard(plugin_root)
    if global_guard == "disabled":
        issues.append("Global MCP guard (mcp-readonly-guard) is DISABLED in hooks.json")

    raw_thr = limits.get("heavyPluginSkillThreshold", 8)
    heavy_threshold = raw_thr if isinstance(raw_thr, int) and not isinstance(raw_thr, bool) and raw_thr >= 1 else 8
    heavy_plugins = detect_unused_heavy_plugins(repo_root, plugin_root, threshold=heavy_threshold)
    if heavy_plugins:
        hp_list = ", ".join(f"{h['plugin']} ({h['skillCount']} skills)" for h in heavy_plugins)
        issues.append(f"Heavy unused plugins: {hp_list} (add to .agents/plugins.json exclude)")

    return {
        "repo": repo_root.name,
        "stage": stage,
        "status": "READY" if not issues else "WARN",
        "issues": issues,
        "globalGuard": global_guard,
        "heavyPlugins": heavy_plugins,
        "mcp": {
            "declared": declared_mcps,
            "toEnable": to_enable,
            "toDisable": to_disable,
        },
        "memory": {
            "hasAgentsMd": has_agents,
            "gateSource": str(gate_info.get("source") or "none"),
            "hasFast": has_fast,
            "hasFull": has_full,
            "hasProdCode": has_prod_code,
            "pendingStages": pending_stages,
        },
        "requiredFiles": {
            "declared": required_files,
            "missing": missing_files,
        },
        "git": {
            "isGit": bool(git_info.get("isGit")),
            "branch": branch,
            "dirtyCount": dirty_count,
            "onProtectedBranch": on_protected,
            "autoCommitOff": auto_commit_off,
        },
    }


def format_preflight_text(report: dict[str, Any]) -> str:
    """Render compact plain-text Pre-Flight report (zero emojis)."""
    stage = report.get("stage") or ""
    header_extra = f", stage={stage}" if stage else ""
    lines = [f"sp-preflight: {report['status']} ({report['repo']}{header_extra})"]

    mcp = report["mcp"]
    if not mcp["declared"]:
        lines.append("- MCP: none declared in AGENTS.md")
    elif not mcp["toEnable"] and not mcp["toDisable"]:
        lines.append(f"- MCP: OK ({', '.join(mcp['declared'])})")
    else:
        lines.append("- MCP: " + format_mcp_notice(mcp["toEnable"], mcp["toDisable"]))

    gg = str(report.get("globalGuard") or "")
    if gg in ("enabled", "disabled"):
        lines.append(f"- Global Guard: {gg.upper()} (mcp-readonly-guard)")

    heavy = report.get("heavyPlugins") or []
    if heavy:
        hp_list = ", ".join(f"{h['plugin']} ({h['skillCount']} skills)" for h in heavy)
        lines.append(f"- Heavy Plugins: WARN: {hp_list} -> exclude via .agents/plugins.json")

    mem = report["memory"]
    lines.append(
        f"- Memory & Gates: AGENTS.md={'OK' if mem['hasAgentsMd'] else 'MISSING'} "
        f"| Gate-Fast={'OK' if mem['hasFast'] else 'NONE'} "
        f"| Gate-Full={'OK' if mem['hasFull'] else 'NONE'} (source={mem['gateSource']}) "
        f"| PendingStages={mem['pendingStages']}"
    )

    req = report["requiredFiles"]
    if req["declared"]:
        if req["missing"]:
            lines.append("- Required-Files: MISSING: " + ", ".join(req["missing"]))
        else:
            lines.append(f"- Required-Files: OK ({len(req['declared'])})")

    git = report["git"]
    if git["isGit"]:
        notes: list[str] = []
        if git.get("onProtectedBranch"):
            notes.append("protected: autopilot skips WIP commits")
        if git.get("autoCommitOff"):
            notes.append("auto-commit=off (AGENTS.md)")
        note = f", {'; '.join(notes)}" if notes else ""
        lines.append(f"- Git: {git['branch'] or 'detached'} (dirty={git['dirtyCount']}{note})")
    else:
        lines.append("- Git: not a git repository")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only Spec Pipeline Pre-Flight readiness checker.")
    ap.add_argument("repo_root", nargs="?", default=".")
    ap.add_argument("--stage", default="", help="Optional PLAN.md stage ID (e.g. Stage-1)")
    ap.add_argument("--plugin-root", default=str(SCRIPT_DIR.parent))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="Exit 1 when status is WARN")
    ns = ap.parse_args()

    raw_target = Path(ns.repo_root)
    if not raw_target.exists():
        print(f"FAIL: repo path not found: {raw_target}", file=sys.stderr)
        return 1
    repo_root = resolve_repo_root(raw_target)
    if not repo_root.is_dir():
        print(f"FAIL: repo root not found: {repo_root}", file=sys.stderr)
        return 1

    plugin_root = Path(ns.plugin_root).resolve()
    report = run_preflight(repo_root, plugin_root, stage=ns.stage.strip())
    if ns.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_preflight_text(report))
    if ns.strict and report["status"] != "READY":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
