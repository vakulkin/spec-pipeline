#!/usr/bin/env python3
"""Session-level Spec Pipeline hooks (PreInvocation context governor & SessionStart MCP check)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

TAIL_READ_BYTES = 262_144
DEFAULT_GLOBAL_MCP_ALLOWLIST = ["cloudflare", "gsheets"]
DEFAULT_SESSION_LIMITS: dict[str, Any] = {
    "contextWindowTokens": 500_000,
    "contextWarnTokens": 120_000,
    "contextHighTokens": 250_000,
    "contextCriticalTokens": 400_000,
    "enableContextNotice": True,
    "enableMcpCheck": True,
    "enablePreflightCheck": True,
    "globalMcpAllowlist": list(DEFAULT_GLOBAL_MCP_ALLOWLIST),
}
MCP_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*|`)?(?:Required-MCP|Project-MCP|MCP-Plugins|MCP)(?:\*\*|`)?\s*:\s*(?:\*\*)?\s*(.+)$"
    r"|^\s*(?:[-*]\s+)?\*\*(?:Required-MCP|Project-MCP|MCP-Plugins|MCP):\*\*\s*(.+)$",
    re.IGNORECASE,
)
REQ_FILES_DECL_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*|`)?(?:Required-Files|Preflight-Files|Required-Configs)(?:\*\*|`)?\s*:\s*(?:\*\*)?\s*(.+)$"
    r"|^\s*(?:[-*]\s+)?\*\*(?:Required-Files|Preflight-Files|Required-Configs):\*\*\s*(.+)$",
    re.IGNORECASE,
)
PREFLIGHT_CMD_RE = re.compile(
    r"^\s*/(sp-(?:build|sync|ship|debug|plan))\b(?:\s+((?:Stage|Wave|Move)-[A-Za-z0-9_.-]+|all))?",
    re.IGNORECASE,
)
ANY_HEAD_RE = re.compile(r"^#{1,4}\s+")
STAGE_HEAD_RE = re.compile(r"^#{1,4}\s+((?:Stage|Wave|Move)-[A-Za-z0-9_.-]+)\b", re.IGNORECASE)
FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
IGNORED_MCP_TOKENS = {"none", "-", "n/a", "na"}
MCP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")


def merge_session_policy_limits(raw_lim: dict[str, Any], limits: dict[str, Any]) -> None:
    """Merge optional session-hook policy limits into guard limits dict in place."""
    for key in ("contextWindowTokens", "contextWarnTokens", "contextHighTokens", "contextCriticalTokens"):
        val = raw_lim.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 1_000:
            limits[key] = val
    for key in ("enableContextNotice", "enableMcpCheck", "enablePreflightCheck"):
        if isinstance(raw_lim.get(key), bool):
            limits[key] = raw_lim[key]
    raw_allow = raw_lim.get("globalMcpAllowlist")
    if isinstance(raw_allow, list):
        limits["globalMcpAllowlist"] = [
            str(item).strip().lower() for item in raw_allow if isinstance(item, str) and item.strip()
        ]


def _fmt_k(tokens: int) -> str:
    return f"{int(round(tokens / 1000.0))}K"


def read_transcript_context(transcript_path: str | Path, state: dict[str, Any] | None = None) -> dict[str, int]:
    """Read latest context token usage from tail (stepping back if needed) plus USER_INPUT/CHECKPOINT counts."""
    out = {"ctxTokens": 0, "prompts": 0, "compacts": 0}
    if not transcript_path:
        return out
    path = Path(str(transcript_path))
    try:
        if not path.is_file():
            return out
        size = path.stat().st_size
    except OSError:
        return out

    # Incremental binary scan for prompt/compact counts using optional state cache (O(delta)).
    path_s = str(path)
    scan_offset = 0
    if state is not None and state.get("txPath") == path_s:
        prev_size = int(state.get("txSize") or 0)
        if prev_size == size:
            out["prompts"] = int(state.get("txPrompts") or 0)
            out["compacts"] = int(state.get("txCompacts") or 0)
            scan_offset = size
        elif 0 < prev_size < size:
            out["prompts"] = int(state.get("txPrompts") or 0)
            out["compacts"] = int(state.get("txCompacts") or 0)
            scan_offset = prev_size

    if scan_offset < size:
        try:
            with path.open("rb") as fh:
                if scan_offset > 0:
                    fh.seek(scan_offset)
                for raw_line in fh:
                    if b'"USER_INPUT"' not in raw_line and b'"CHECKPOINT"' not in raw_line:
                        continue
                    try:
                        ev = json.loads(raw_line)
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if not isinstance(ev, dict):
                        continue
                    ev_type = ev.get("type")
                    if ev_type == "USER_INPUT":
                        out["prompts"] += 1
                    elif ev_type == "CHECKPOINT":
                        out["compacts"] += 1
        except OSError:
            return out
        if state is not None:
            state["txPath"] = path_s
            state["txSize"] = size
            state["txPrompts"] = out["prompts"]
            state["txCompacts"] = out["compacts"]

    # Bounded backward tail scan (up to 4 MB) for latest PLANNER_RESPONSE token usage.
    try:
        min_pos = max(0, size - TAIL_READ_BYTES * 16)
        end = size
        carry = b""
        with path.open("rb") as fh:
            while end > min_pos:
                offset = max(0, end - TAIL_READ_BYTES)
                fh.seek(offset)
                chunk = fh.read(end - offset) + carry
                lines = chunk.splitlines()
                if offset > 0:
                    nl_pos = chunk.find(b"\n")
                    if nl_pos == -1:
                        # Single line exceeds current chunk; keep tail cap bounded and step strictly backward.
                        carry = chunk if len(chunk) <= TAIL_READ_BYTES * 4 else b""
                        end = offset
                        continue
                    carry = chunk[:nl_pos]
                    lines = chunk[nl_pos + 1 :].splitlines()
                else:
                    carry = b""
                for raw_line in reversed(lines):
                    if b'"PLANNER_RESPONSE"' not in raw_line:
                        continue
                    try:
                        ev = json.loads(raw_line)
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if not isinstance(ev, dict) or ev.get("type") != "PLANNER_RESPONSE":
                        continue
                    ctx = int(ev.get("input_tokens") or 0) + int(ev.get("cache_read_tokens") or 0)
                    if ctx > 0:
                        out["ctxTokens"] = ctx
                        return out
                if offset == 0:
                    break
                end = offset
    except (OSError, ValueError, TypeError):
        pass
    return out


def _build_context_notice(
    payload: dict[str, Any],
    limits: dict[str, Any],
    state: dict[str, Any],
) -> tuple[str, str, bool]:
    """Return (user_markdown, system_message, state_changed) for Context Governor."""
    prev_tx_size = state.get("txSize")
    stats = read_transcript_context(str(payload.get("transcriptPath") or ""), state=state)
    ctx = int(stats["ctxTokens"])
    prompts = int(stats["prompts"])
    compacts = int(stats["compacts"])
    state_changed = state.get("txSize") != prev_tx_size

    seen_compacts = int(state.get("seenCompacts") or 0)
    if compacts > seen_compacts:
        state["reads"] = {}
        state["seenCompacts"] = compacts
        state_changed = True

    win = max(10_000, int(limits.get("contextWindowTokens", 500_000)))
    warn_t = max(1_000, int(limits.get("contextWarnTokens", 120_000)))
    high_t = max(warn_t, int(limits.get("contextHighTokens", 250_000)))
    crit_t = max(high_t, int(limits.get("contextCriticalTokens", 400_000)))

    if ctx < warn_t and compacts == 0:
        return "", "", state_changed

    ctx_k = _fmt_k(ctx)
    win_k = _fmt_k(win)
    warn_k = _fmt_k(warn_t)
    pct = min(100, int(round(ctx / win * 100.0)))
    prompts_note = f", {prompts} prompts" if prompts > 0 else ""
    compact_note = f", compacted {compacts}x" if compacts > 0 else ""
    prev_bucket = str(state.get("ctxNotifiedBucket") or "")
    sys_msg = ""

    if ctx >= crit_t or compacts > 0:
        user_md = f"**Context CRITICAL: {ctx_k} / {win_k} ({pct}%{prompts_note}{compact_note})** - start a NEW CHAT now."
        if prev_bucket != "critical":
            sys_msg = (
                f"Context is critical ({ctx_k}/{win_k}{compact_note}). "
                "Finish concisely and end with Next: Chat: NEW CHAT."
            )
            state["ctxNotifiedBucket"] = "critical"
            state_changed = True
    elif ctx >= high_t:
        user_md = (
            f"**Context HIGH: {ctx_k} / {win_k} ({pct}%{prompts_note})** - "
            f"recommended limit ({warn_k}) exceeded. Finish the current step and switch to a NEW CHAT."
        )
        if prev_bucket not in ("high", "critical"):
            sys_msg = (
                f"Context is high ({ctx_k}/{win_k}). Wrap up the current step cleanly, "
                "avoid starting a new stage or audit in this chat, and end with Next: Chat: NEW CHAT."
            )
            state["ctxNotifiedBucket"] = "high"
            state_changed = True
    else:
        user_md = (
            f"**Context: {ctx_k} / {win_k} ({pct}%{prompts_note})** - "
            f"optimal limit ({warn_k}) exceeded. Start a NEW CHAT (or run /compact) before the next task "
            "to avoid Model-Switch Cold overhead."
        )
    return user_md, sys_msg, state_changed


def extract_stage_mcps(plan_path: Path, stage_id: str) -> list[str]:
    """Fence-aware extractor for MCP: lines inside a specific PLAN.md stage (no truncation)."""
    if not stage_id or not plan_path.is_file():
        return []
    try:
        lines = plan_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    target = stage_id.lower()
    collecting = False
    in_fence = False
    body: list[str] = []
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            if collecting:
                body.append(line)
            continue
        if in_fence:
            if collecting:
                body.append(line)
            continue
        m = STAGE_HEAD_RE.match(line)
        if m:
            if collecting:
                break
            if m.group(1).lower() == target:
                collecting = True
            continue
        if collecting and ANY_HEAD_RE.match(line):
            break
        if collecting:
            body.append(line)
    return parse_declared_mcp_plugins_from_lines(body) if body else []


def safe_required_file_exists(repo_root: Path, rel: str) -> bool:
    """Existence check only; rejects symlinks/paths resolving outside repo_root."""
    try:
        root_res = repo_root.resolve()
        target_res = (repo_root / rel).resolve()
        if not target_res.is_relative_to(root_res):
            return False
        return target_res.exists()
    except (OSError, ValueError, RuntimeError):
        return False


def _build_preflight_notice(
    payload: dict[str, Any],
    limits: dict[str, Any],
    plugin_root: Path,
) -> tuple[str, str]:
    """Run lightweight Pre-Flight on /sp-build|sync|ship|debug|plan commands; silent when ready."""
    last_user = str(payload.get("lastUserInput") or "")
    m = PREFLIGHT_CMD_RE.match(last_user)
    if not m:
        return "", ""
    cmd_name = "/" + m.group(1).lower()
    arg_token = str(m.group(2) or "")
    stage_id = arg_token if arg_token and arg_token.lower() != "all" else ""
    is_build_all = cmd_name == "/sp-build" and arg_token.lower() == "all"

    workspaces = [Path(str(w)) for w in (payload.get("workspacePaths") or []) if w]
    if not workspaces:
        return "", ""
    allowlist = {
        str(x).strip().lower() for x in (limits.get("globalMcpAllowlist") or []) if isinstance(x, str) and x.strip()
    }

    declared_mcps: list[str] = []
    seen_mcp: set[str] = set()
    missing_files: list[str] = []
    missing_gates: list[str] = []

    for ws in workspaces:
        agents_md = ws / "AGENTS.md"
        ws_mcps = parse_declared_mcp_plugins(agents_md) + extract_stage_mcps(ws / "docs" / "PLAN.md", stage_id)
        for slug in ws_mcps:
            if slug not in seen_mcp:
                seen_mcp.add(slug)
                declared_mcps.append(slug)
        for rel in parse_declared_required_files(agents_md):
            if not safe_required_file_exists(ws, rel) and rel not in missing_files:
                missing_files.append(rel)
        if is_build_all:
            try:
                import _sp_waves as waves
                from _sp_common import list_prod_files
                if list_prod_files(ws) and not waves.detect_gate_commands(ws).get("full"):
                    missing_gates.append(f"{ws.name}: Gate-Full missing")
            except (ImportError, OSError, ValueError):
                continue

    to_enable, to_disable = (
        evaluate_mcp_status(declared_mcps, plugin_root, allowlist) if declared_mcps else ([], [])
    )
    parts: list[str] = []
    if to_enable or to_disable:
        parts.append(format_mcp_notice(to_enable, to_disable))
    if missing_files:
        parts.append("Missing files: " + ", ".join(missing_files))
    if missing_gates:
        parts.append("; ".join(missing_gates))
    if check_global_mcp_guard(plugin_root) == "disabled":
        parts.append("Global MCP guard (mcp-readonly-guard) is DISABLED in hooks.json")

    if not parts:
        return "", ""
    label = f"{cmd_name} {stage_id}".strip() if stage_id else cmd_name
    user_md = f"**Pre-Flight check ({label}):** " + " | ".join(parts)
    sys_msg = (
        f"Pre-Flight check found readiness issues for {label}. "
        "Mention them first and ask the user to toggle MCPs or fix missing prerequisites before starting edits."
    )
    return user_md, sys_msg


def handle_pre_invocation(
    payload: dict[str, Any],
    policy: dict[str, Any],
    state: dict[str, Any],
    is_subagent: bool,
    plugin_root: Path | None = None,
) -> tuple[dict[str, Any], bool]:
    """Emit advisory context-size and command-start Pre-Flight notices on turn start (invocationNum == 0)."""
    limits = policy.get("limits") or {}
    if is_subagent or int(payload.get("invocationNum") or 0) != 0:
        return {}, False

    md_parts: list[str] = []
    sys_parts: list[str] = []
    state_changed = False

    if limits.get("enableContextNotice", True):
        ctx_md, ctx_sys, state_changed = _build_context_notice(payload, limits, state)
        if ctx_md:
            md_parts.append(ctx_md)
        if ctx_sys:
            sys_parts.append(ctx_sys)

    if plugin_root is not None and limits.get("enablePreflightCheck", True):
        pf_md, pf_sys = _build_preflight_notice(payload, limits, plugin_root)
        if pf_md:
            md_parts.append(pf_md)
        if pf_sys:
            sys_parts.append(pf_sys)

    if not md_parts:
        return {}, state_changed

    out = {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": " ".join(sys_parts),
                    "metadata": {"user_markdown": "\n\n".join(md_parts)},
                }
            }
        ]
    }
    return out, state_changed


def parse_declared_mcp_plugins_from_lines(lines: list[str]) -> list[str]:
    """Extract declared MCP plugin slugs from lines outside fenced code blocks."""
    found: list[str] = []
    seen: set[str] = set()
    in_fence = False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = MCP_LINE_RE.match(line)
        if not m:
            continue
        raw_val = (m.group(1) or m.group(2) or "").strip()
        raw_val = re.sub(r"\s+\([^)]*\)\s*$", "", raw_val)
        raw_val = re.sub(r"\s+#.*$", "", raw_val)
        raw_val = re.sub(r"\([^)]*\)", " ", raw_val)
        for part in re.split(r"[,;]+", raw_val):
            for tok in part.strip().split():
                cleaned = tok.strip("`*'\"()[]{}").lower()
                if not cleaned or cleaned in IGNORED_MCP_TOKENS:
                    continue
                if MCP_SLUG_RE.match(cleaned) and cleaned not in seen:
                    seen.add(cleaned)
                    found.append(cleaned)
    return found


def parse_declared_mcp_plugins(agents_md_path: Path) -> list[str]:
    """Extract declared MCP plugin slugs from AGENTS.md outside fenced code blocks."""
    try:
        if not agents_md_path.is_file():
            return []
        lines = agents_md_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return parse_declared_mcp_plugins_from_lines(lines)


def parse_declared_required_files(agents_md_path: Path) -> list[str]:
    """Extract safe repo-relative required file paths from AGENTS.md outside fenced blocks."""
    try:
        if not agents_md_path.is_file():
            return []
        lines = agents_md_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    found: list[str] = []
    seen: set[str] = set()
    in_fence = False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = REQ_FILES_DECL_RE.match(line)
        if not m:
            continue
        raw_val = (m.group(1) or m.group(2) or "").strip()
        raw_val = re.sub(r"\s+#.*$", "", raw_val)
        raw_val = re.sub(r"\s+\([^)]*\)\s*$", "", raw_val)
        for part in re.split(r"[,;]+", raw_val):
            for tok in part.strip().split():
                cleaned = tok.strip("`*'\"[]{}").replace("\\", "/")
                if not cleaned or cleaned.lower() in IGNORED_MCP_TOKENS:
                    continue
                if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
                    continue
                if ".." in Path(cleaned).parts:
                    continue
                if cleaned not in seen:
                    seen.add(cleaned)
                    found.append(cleaned)
    return found


def _scan_installed_mcp_plugins(plugins_dir: Path) -> list[dict[str, Any]]:
    """List installed sibling plugins that contain mcp_config.json."""
    items: list[dict[str, Any]] = []
    if not plugins_dir.is_dir():
        return items
    try:
        children = sorted(plugins_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return items
    for child in children:
        try:
            if not child.is_dir() or not (child / "mcp_config.json").is_file():
                continue
            name = child.name
            disabled = False
            pj_path = child / "plugin.json"
            if pj_path.is_file():
                pj = json.loads(pj_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(pj, dict):
                    raw_name = str(pj.get("name") or "").strip()
                    if raw_name:
                        name = raw_name
                    disabled = bool(pj.get("disabled", False))
            items.append({"dir": child.name, "name": name, "disabled": disabled})
        except (OSError, ValueError):
            continue
    return items


def evaluate_mcp_status(
    declared: list[str],
    plugin_root: Path,
    allowlist: set[str],
) -> tuple[list[str], list[str]]:
    """Return (to_enable, to_disable) markdown entries comparing declared vs installed MCP plugins."""
    installed = _scan_installed_mcp_plugins(plugin_root.parent)
    by_key: dict[str, dict[str, Any]] = {}
    for item in installed:
        by_key[item["dir"].lower()] = item
        by_key[item["name"].lower()] = item

    to_enable: list[str] = []
    for slug in declared:
        match = by_key.get(slug)
        if match is None:
            to_enable.append(f"{slug} (not installed)")
        elif match["disabled"]:
            to_enable.append(f"[{match['name']}](customization://{match['dir']})")

    declared_set = set(declared)
    to_disable: list[str] = []
    for item in installed:
        if item["disabled"]:
            continue
        keys = {item["dir"].lower(), item["name"].lower()}
        if keys & declared_set or keys & allowlist:
            continue
        to_disable.append(f"[{item['name']}](customization://{item['dir']})")
    return to_enable, to_disable


def format_mcp_notice(to_enable: list[str], to_disable: list[str]) -> str:
    """Format compact plain-text MCP mismatch summary."""
    parts: list[str] = []
    if to_enable:
        parts.append("Enable: " + ", ".join(to_enable))
    if to_disable:
        parts.append("Disable foreign: " + ", ".join(to_disable))
    return " | ".join(parts)


def check_global_mcp_guard(plugin_root: Path) -> str:
    """Return 'enabled', 'disabled', or 'not_configured' for global mcp-readonly-guard."""
    hooks_path = plugin_root.parent.parent / "hooks.json"
    try:
        if not hooks_path.is_file():
            return "not_configured"
        loaded = json.loads(hooks_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return "not_configured"
    if not isinstance(loaded, dict):
        return "not_configured"
    entry = loaded.get("mcp-readonly-guard")
    if not isinstance(entry, dict):
        return "not_configured"
    return "disabled" if entry.get("enabled") is False else "enabled"


def handle_session_start(
    payload: dict[str, Any],
    policy: dict[str, Any],
    plugin_root: Path,
    is_subagent: bool,
) -> dict[str, Any]:
    """Compare MCP plugins declared in workspace AGENTS.md with installed plugin state and global guard."""
    limits = policy.get("limits") or {}
    if is_subagent:
        return {}

    md_parts: list[str] = []
    if limits.get("enableMcpCheck", True):
        declared: list[str] = []
        seen_decl: set[str] = set()
        for raw_ws in payload.get("workspacePaths") or []:
            if not raw_ws:
                continue
            for slug in parse_declared_mcp_plugins(Path(str(raw_ws)) / "AGENTS.md"):
                if slug not in seen_decl:
                    seen_decl.add(slug)
                    declared.append(slug)
        if declared:
            allowlist = {
                str(x).strip().lower() for x in (limits.get("globalMcpAllowlist") or []) if isinstance(x, str) and x.strip()
            }
            to_enable, to_disable = evaluate_mcp_status(declared, plugin_root, allowlist)
            if to_enable or to_disable:
                md_parts.append("**Project MCP check:** " + format_mcp_notice(to_enable, to_disable))

    if check_global_mcp_guard(plugin_root) == "disabled":
        md_parts.append("**Global MCP guard:** mcp-readonly-guard is DISABLED in hooks.json")

    if not md_parts:
        return {}

    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": "",
                    "metadata": {"user_markdown": "\n\n".join(md_parts)},
                }
            }
        ]
    }
