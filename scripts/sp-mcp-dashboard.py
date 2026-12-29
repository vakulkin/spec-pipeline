#!/usr/bin/env python3
"""Read-only lazy stdio MCP App server for the Spec Pipeline dashboard."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import CHECK_RE, STAGE_HEADING_RE, safe_read_text, strip_fenced_blocks  # noqa: E402
from _sp_harness_audit import HEAVY_PLUGIN_SKILL_THRESHOLD, detect_unused_heavy_plugins  # noqa: E402
from _sp_radar import resolve_data_dir, resolve_plugin_version  # noqa: E402

DEFAULT_PLUGIN_ROOT = SCRIPT_DIR.parent
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
DASHBOARD_URI = "ui://spec-pipeline/dashboard.html"
DASHBOARD_MIME = "text/html;profile=mcp-app"
DASHBOARD_TITLE = "Spec Pipeline"
MAX_STAGES = 40
MAX_MESSAGES = 8
MAX_HISTORY_ITEMS = 8
CSRF_ENV_KEY = "ANTIGRAVITY_CSRF_TOKEN"
STAGE_ID_SPACE_RE = re.compile(r"\s+")
TRAILING_CHECK_RE = re.compile(r"`?\[[ xX]\]`?")


def _secret_values() -> list[str]:
    csrf = os.environ.get(CSRF_ENV_KEY, "")
    return [csrf] if len(csrf) >= 4 else []


def _scrub(value: Any, secrets: list[str]) -> Any:
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in secrets:
            if secret in value:
                value = value.replace(secret, "[REDACTED]")
        return value
    if isinstance(value, list):
        return [_scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {k: _scrub(v, secrets) for k, v in value.items()}
    return value


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _load_heavy_threshold(plugin_root: Path) -> int:
    policy_path = plugin_root / "config" / "guard-policy.json"
    if not policy_path.is_file():
        return HEAVY_PLUGIN_SKILL_THRESHOLD
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return HEAVY_PLUGIN_SKILL_THRESHOLD
    limits = data.get("limits") if isinstance(data, dict) else None
    val = limits.get("heavyPluginSkillThreshold") if isinstance(limits, dict) else None
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 1 else HEAVY_PLUGIN_SKILL_THRESHOLD


def _parse_plan_progress(workspace: Path | None) -> dict[str, Any]:
    empty = {"present": False, "path": "", "total": 0, "done": 0, "pending": 0, "percent": 0, "stages": []}
    if workspace is None or not workspace.is_dir():
        return empty
    plan_path, rel_path = None, ""
    for candidate in ("docs/PLAN.md", "PLAN.md"):
        cand = workspace / candidate
        if cand.is_file():
            plan_path, rel_path = cand, candidate
            break
    if plan_path is None:
        return empty
    text, _ = safe_read_text(plan_path)
    if text is None:
        return empty
    stages: list[dict[str, Any]] = []
    done_count = 0
    for _, line in strip_fenced_blocks(text.splitlines()):
        hm = STAGE_HEADING_RE.match(line)
        if not hm or not (cm := CHECK_RE.search(line)):
            continue
        done = cm.group(1).lower() == "x"
        done_count += int(done)
        title = TRAILING_CHECK_RE.sub("", hm.group(2)).strip(" \t\u2014\u2013-:")
        stages.append({"id": STAGE_ID_SPACE_RE.sub("-", hm.group(1).strip()), "title": title[:96], "done": done})
    total = len(stages)
    return {
        "present": True,
        "path": rel_path,
        "total": total,
        "done": done_count,
        "pending": total - done_count,
        "percent": int(round((done_count / total) * 100)) if total else 0,
        "stages": stages[:MAX_STAGES],
    }


def _run_verify_summary(workspace: Path | None, plugin_root: Path) -> dict[str, Any]:
    if workspace is None or not workspace.is_dir():
        return {"status": "IDLE", "summary": "No workspace selected", "warnings": [], "errors": []}
    verify_path = plugin_root / "scripts" / "sp-verify.py"
    if not verify_path.is_file():
        return {"status": "UNAVAILABLE", "summary": "sp-verify.py not found", "warnings": [], "errors": []}
    try:
        spec = importlib.util.spec_from_file_location("sp_verify_readonly", verify_path)
        if spec is None or spec.loader is None:
            return {"status": "UNAVAILABLE", "summary": "cannot load sp-verify.py", "warnings": [], "errors": []}
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        code, lines_out = mod.verify_repository(workspace, strict_budgets=False, full_scan=False)
    except (OSError, ValueError, ImportError, RuntimeError, TypeError) as exc:
        return {"status": "ERROR", "summary": f"verify failed: {type(exc).__name__}", "warnings": [], "errors": []}
    warnings = [ln[6:].strip()[:160] for ln in lines_out if ln.startswith("WARN:")][:MAX_MESSAGES]
    errors = [ln[5:].strip()[:160] for ln in lines_out if ln.startswith("ERR:")][:MAX_MESSAGES]
    summary = lines_out[0][:180] if lines_out else ("sp-verify: PASS" if code == 0 else "sp-verify: FAIL")
    return {"status": "PASS" if code == 0 else "FAIL", "summary": summary, "warnings": warnings, "errors": errors}


def _read_eval_history(data_dir: Path) -> list[dict[str, Any]]:
    history_path = data_dir / "eval-history.jsonl"
    if not history_path.is_file():
        return []
    try:
        raw_lines = history_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    entries: list[dict[str, Any]] = []
    for line in raw_lines:
        s = line.strip()
        if not s:
            continue
        try:
            item = json.loads(s)
        except ValueError:
            continue
        if isinstance(item, dict):
            entries.append(item)
    return entries


def _compute_eval_section(data_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    history = _read_eval_history(data_dir)
    if not history:
        return (
            {
                "hasData": False, "msCPct": 0.0, "coldPct": 0.0, "tokensPerTask": 0.0,
                "avgTurns": 0.0, "retries": 0, "sessions": 0, "pluginVersion": "", "timestamp": "",
            },
            {
                "available": False, "entryCount": 0, "previousVersion": "", "tokensPerTask": None,
                "coldPct": None, "msCPct": None, "avgTurns": None, "retries": None, "history": [],
            },
        )
    latest = history[-1]
    prev = history[-2] if len(history) >= 2 else None

    def _flt(rec: dict[str, Any], key: str) -> float:
        return round(float(rec[key]), 1) if _is_num(rec.get(key)) else 0.0

    def _num_int(rec: dict[str, Any], key: str) -> int:
        return int(rec[key]) if _is_num(rec.get(key)) else 0

    def _delta(key: str, as_int: bool = False) -> float | int | None:
        if prev is None or not (_is_num(latest.get(key)) and _is_num(prev.get(key))):
            return None
        return (int(latest[key]) - int(prev[key])) if as_int else round(float(latest[key]) - float(prev[key]), 1)

    telemetry = {
        "hasData": True,
        "msCPct": _flt(latest, "msCPct"),
        "coldPct": _flt(latest, "coldPct"),
        "tokensPerTask": _flt(latest, "tokensPerTask"),
        "avgTurns": _flt(latest, "avgTurns"),
        "retries": _num_int(latest, "retries"),
        "sessions": _num_int(latest, "sessions"),
        "pluginVersion": str(latest.get("pluginVersion") or ""),
        "timestamp": str(latest.get("timestamp") or ""),
    }
    compact_history = [
        {
            "version": str(item.get("pluginVersion") or ""),
            "timestamp": str(item.get("timestamp") or ""),
            "msCPct": _flt(item, "msCPct"),
            "coldPct": _flt(item, "coldPct"),
            "tokensPerTask": _flt(item, "tokensPerTask"),
            "avgTurns": _flt(item, "avgTurns"),
            "retries": _num_int(item, "retries"),
        }
        for item in history[-MAX_HISTORY_ITEMS:]
    ]
    eval_deltas = {
        "available": prev is not None,
        "entryCount": len(history),
        "previousVersion": str(prev.get("pluginVersion") or "") if prev else "",
        "tokensPerTask": _delta("tokensPerTask"),
        "coldPct": _delta("coldPct"),
        "msCPct": _delta("msCPct"),
        "avgTurns": _delta("avgTurns"),
        "retries": _delta("retries", as_int=True),
        "history": compact_history,
    }
    return telemetry, eval_deltas


def _resolve_workspace_arg(raw_ws: Any, default_ws: Path | None) -> Path | None:
    if isinstance(raw_ws, str) and raw_ws.strip():
        cand = Path(raw_ws.strip()).expanduser()
        if ".." not in cand.parts and cand.is_dir():
            return cand.resolve()
    return default_ws.resolve() if default_ws is not None and default_ws.is_dir() else None


def build_snapshot(workspace: Path | None, data_dir: Path, plugin_root: Path) -> dict[str, Any]:
    """Build a strictly read-only dashboard snapshot safe for MCP clients."""
    telemetry, eval_deltas = _compute_eval_section(data_dir)
    threshold = _load_heavy_threshold(plugin_root)
    heavy = detect_unused_heavy_plugins(workspace, plugin_root, threshold=threshold)
    snapshot = {
        "generatedAt": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "pluginVersion": resolve_plugin_version(plugin_root) or "unknown",
        "workspace": str(workspace) if workspace is not None else "",
        "workspaceName": workspace.name if workspace is not None else "",
        "plan": _parse_plan_progress(workspace),
        "verify": _run_verify_summary(workspace, plugin_root),
        "telemetry": telemetry,
        "evalDeltas": eval_deltas,
        "heavyPlugins": heavy[:MAX_MESSAGES],
        "heavyThreshold": threshold,
    }
    return _scrub(snapshot, _secret_values())


def _compact_summary(snap: dict[str, Any]) -> str:
    plan, tel = snap["plan"], snap["telemetry"]
    plan_txt = f"{plan['done']}/{plan['total']} done" if plan["present"] else "no PLAN.md"
    tel_txt = f"msC={tel['msCPct']:.1f}% Cold={tel['coldPct']:.1f}%" if tel["hasData"] else "no eval history"
    return (
        f"Spec Pipeline v{snap['pluginVersion']} | PLAN: {plan_txt} | "
        f"Verify: {snap['verify']['status']} | {tel_txt} | Heavy warnings: {len(snap['heavyPlugins'])}"
    )


def _tool_definitions() -> list[dict[str, Any]]:
    schema = {
        "type": "object",
        "properties": {"workspace": {"type": "string", "description": "Optional repository workspace path."}},
        "required": [],
        "additionalProperties": False,
    }
    return [
        {
            "name": "sp_open_dashboard",
            "title": DASHBOARD_TITLE,
            "description": "Open the read-only Spec Pipeline dashboard.",
            "inputSchema": schema,
            "_meta": {
                "ui": {"resourceUri": DASHBOARD_URI},
                "com.google.antigravity/ui": {
                    "entrypoints": [
                        {"type": "aux_pane", "title": DASHBOARD_TITLE},
                        {"type": "global", "title": DASHBOARD_TITLE},
                    ]
                },
            },
        },
        {
            "name": "sp_refresh_dashboard",
            "title": "Refresh Spec Pipeline Dashboard",
            "description": "Refresh read-only dashboard metrics without a model turn.",
            "inputSchema": schema,
            "_meta": {"ui": {"visibility": ["app"]}},
        },
    ]


def handle_request(
    msg: dict[str, Any],
    data_dir: Path,
    default_ws: Path | None,
    plugin_root: Path,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 request or notification; return None for notifications."""
    msg_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if "id" not in msg or method.startswith("notifications/"):
        return None

    def _ok(result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": _scrub(result, _secret_values())}

    def _err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    if method == "initialize":
        req_ver = params.get("protocolVersion")
        proto = req_ver if isinstance(req_ver, str) and req_ver.strip() else DEFAULT_PROTOCOL_VERSION
        return _ok({
            "protocolVersion": proto,
            "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False}},
            "serverInfo": {"name": "spec-pipeline-dashboard", "version": resolve_plugin_version(plugin_root) or "unknown"},
        })
    if method == "ping":
        return _ok({})
    if method == "tools/list":
        return _ok({"tools": _tool_definitions()})
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name not in ("sp_open_dashboard", "sp_refresh_dashboard"):
            return _err(-32602, f"Unknown tool: {name}")
        snap = build_snapshot(_resolve_workspace_arg(args.get("workspace"), default_ws), data_dir, plugin_root)
        return _ok({"content": [{"type": "text", "text": _compact_summary(snap)}], "structuredContent": snap, "isError": False})
    if method == "resources/list":
        return _ok({"resources": [{
            "uri": DASHBOARD_URI,
            "name": "Spec Pipeline Dashboard",
            "description": "Self-contained read-only dashboard UI for Spec Pipeline.",
            "mimeType": DASHBOARD_MIME,
            "_meta": {"ui": {"prefersBorder": False}},
        }]})
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if uri != DASHBOARD_URI:
            return _err(-32002, f"Resource not found: {uri}")
        try:
            html_text = (plugin_root / "assets" / "dashboard.html").read_text(encoding="utf-8")
        except OSError as exc:
            return _err(-32603, f"Cannot read dashboard resource: {type(exc).__name__}")
        return _ok({"contents": [{
            "uri": DASHBOARD_URI,
            "mimeType": DASHBOARD_MIME,
            "text": html_text,
            "_meta": {"ui": {"prefersBorder": False}},
        }]})
    return _err(-32601, f"Method not found: {method}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only stdio MCP App server for Spec Pipeline dashboard.")
    ap.add_argument("--data-dir", default="", help="Mutable state directory containing eval-history.jsonl")
    ap.add_argument("--workspace", default="", help="Optional default repository workspace directory")
    ap.add_argument("--plugin-root", default=str(DEFAULT_PLUGIN_ROOT), help="Plugin root directory")
    ns = ap.parse_args(argv)

    plugin_root = Path(ns.plugin_root).expanduser().resolve()
    data_dir = resolve_data_dir(Path(ns.data_dir).expanduser()) if ns.data_dir.strip() else resolve_data_dir()
    raw_ws = ns.workspace.strip() or os.getcwd()
    default_ws = Path(raw_ws).expanduser().resolve() if raw_ws and Path(raw_ws).expanduser().is_dir() else None
    secrets = _secret_values()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            resp: dict[str, Any] | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = (
                handle_request(msg, data_dir=data_dir, default_ws=default_ws, plugin_root=plugin_root)
                if isinstance(msg, dict)
                else {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
            )
        if resp is not None:
            sys.stdout.write(_scrub(json.dumps(resp, ensure_ascii=True), secrets) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
