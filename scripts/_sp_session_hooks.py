#!/usr/bin/env python3
"""Session-level Spec Pipeline hooks (PreInvocation context governor & SessionStart MCP check)."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from _sp_common import parse_project_code, read_plugin_meta  # noqa: E402
from _sp_radar import build_local_drift_badge, build_unseen_radar_badge, build_update_reminder  # noqa: E402

TAIL_READ_BYTES = 262_144
SESSION_SKELETON_MAX_BYTES = 600
DEFAULT_MODELS: dict[str, str] = {
    "worker": "Gemini Helium (High)",
    "retry": "Gemini Neon (High)",
    "sync": "Gemini Helium (Medium)",
    "handoff": "Orchestrator (Neon)",
}
DEFAULT_GLOBAL_MCP_ALLOWLIST = ["cloudflare", "github"]
DEFAULT_SESSION_LIMITS: dict[str, Any] = {
    "contextWindowTokens": 500_000,
    "contextWarnTokens": 120_000,
    "contextHighTokens": 200_000,
    "contextCriticalTokens": 400_000,
    "enableContextNotice": True,
    "enableAutoHandoff": True,
    "models": dict(DEFAULT_MODELS),
    "enableMcpCheck": True,
    "enablePreflightCheck": True,
    "updateReminderDays": 14,
    "heavyPluginSkillThreshold": 8,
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


def _load_policy_limits(plugin_root: Path, data_dir: Path | None, label: str) -> list[tuple[Path, dict[str, Any]]]:
    out: list[tuple[Path, dict[str, Any]]] = []
    for p in (plugin_root / "config" / "guard-policy.json", *([data_dir / "guard-policy.json"] if data_dir else [])):
        if not p.is_file():
            continue
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"Failed to parse {label} from {p}: {exc}") from exc
        if not isinstance(loaded, dict) or ((lim := loaded.get("limits")) is not None and not isinstance(lim, dict)):
            raise ValueError(f"Invalid policy or limits block in {p} while reading {label}.")
        if lim is not None:
            out.append((p, lim))
    return out


def load_raw_model_limits(plugin_root: Path, data_dir: Path | None = None) -> dict[str, Any]:
    """Read raw limits.models from guard-policy.json merged with optional $PLUGIN_DATA override."""
    models: dict[str, Any] = {}
    for p, lim in _load_policy_limits(plugin_root, data_dir, "limits.models"):
        if "models" in lim:
            if not isinstance(lim["models"], dict):
                raise ValueError(f"Invalid limits.models in {p}: expected object.")
            models.update(lim["models"])
    return models


def load_model_registry(plugin_root: Path, data_dir: Path | None = None) -> dict[str, Any]:
    """Load limits.modelRegistry (validDisplayNames, handoffSlugMap) with $PLUGIN_DATA overrides."""
    names, slug_map = [], {}
    for p, lim in _load_policy_limits(plugin_root, data_dir, "limits.modelRegistry"):
        if "modelRegistry" not in lim:
            continue
        if not isinstance((reg := lim["modelRegistry"]), dict):
            raise ValueError(f"Invalid limits.modelRegistry in {p}: expected object.")
        if "validDisplayNames" in reg:
            if not isinstance((rn := reg["validDisplayNames"]), list) or not rn or not all(isinstance(x, str) and x.strip() for x in rn):
                raise ValueError(f"Invalid limits.modelRegistry.validDisplayNames in {p}: expected non-empty strings.")
            names = [x.strip() for x in rn]
        if "handoffSlugMap" in reg:
            if not isinstance((rm := reg["handoffSlugMap"]), dict) or not rm or not all(isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip() for k, v in rm.items()):
                raise ValueError(f"Invalid limits.modelRegistry.handoffSlugMap in {p}: expected non-empty string map.")
            slug_map.update({k.strip(): v.strip() for k, v in rm.items()})
    if not names or not slug_map:
        raise ValueError("Missing or empty limits.modelRegistry in config/guard-policy.json.")
    return {"validDisplayNames": frozenset(names), "handoffSlugMap": slug_map}


def merge_session_policy_limits(raw_lim: dict[str, Any], limits: dict[str, Any]) -> None:
    """Merge optional session-hook policy limits into guard limits dict in place."""
    for key in ("contextWindowTokens", "contextWarnTokens", "contextHighTokens", "contextCriticalTokens"):
        val = raw_lim.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 1_000:
            limits[key] = val
    for key in ("enableContextNotice", "enableAutoHandoff", "enableMcpCheck", "enablePreflightCheck"):
        if isinstance(raw_lim.get(key), bool):
            limits[key] = raw_lim[key]
    raw_models = raw_lim.get("models")
    if isinstance(raw_models, dict):
        merged_models = dict(limits["models"]) if isinstance(limits.get("models"), dict) else dict(DEFAULT_MODELS)
        for mkey, mval in raw_models.items():
            if isinstance(mkey, str) and mkey.strip() and isinstance(mval, str) and mval.strip():
                merged_models[mkey.strip()] = mval.strip()
        limits["models"] = merged_models
    rem_days = raw_lim.get("updateReminderDays")
    if isinstance(rem_days, int) and not isinstance(rem_days, bool) and rem_days >= 0:
        limits["updateReminderDays"] = rem_days
    heavy_thr = raw_lim.get("heavyPluginSkillThreshold")
    if isinstance(heavy_thr, int) and not isinstance(heavy_thr, bool) and heavy_thr >= 1:
        limits["heavyPluginSkillThreshold"] = heavy_thr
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
        if 0 < prev_size <= size:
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
            state.update(txPath=path_s, txSize=size, txPrompts=out["prompts"], txCompacts=out["compacts"])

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
    high_t = max(warn_t, int(limits.get("contextHighTokens", 200_000)))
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
    auto_handoff = bool(limits.get("enableAutoHandoff", True))
    models = limits.get("models") if isinstance(limits.get("models"), dict) else {}
    raw_handoff_model = models.get("handoff")
    handoff_model = raw_handoff_model.strip() if isinstance(raw_handoff_model, str) else ""
    model_flag = f' --model "{handoff_model}"' if handoff_model else ""
    sys_msg = ""

    if ctx >= crit_t or compacts > 0:
        bucket = "critical"
        escalate_from: tuple[str, ...] = ("critical",)
        action_md = "hand off immediately to a fresh chat." if auto_handoff else "start a NEW CHAT now."
        user_md = f"**Context CRITICAL: {ctx_k} / {win_k} ({pct}%{prompts_note}{compact_note})** - {action_md}"
        handoff_msg = (
            f"Context is critical ({ctx_k}/{win_k}{compact_note}). Stop new edits and hand off immediately "
            f"via scripts/sp-handoff.py{model_flag} per references/handoff.md."
        )
        legacy_msg = (
            f"Context is critical ({ctx_k}/{win_k}{compact_note}). "
            "Finish concisely and end with Next: Chat: NEW CHAT."
        )
    elif ctx >= high_t:
        bucket = "high"
        escalate_from = ("high", "critical")
        action_md = (
            "Finish the current step and hand off immediately."
            if auto_handoff
            else "Finish the current step and switch to a NEW CHAT."
        )
        user_md = (
            f"**Context HIGH: {ctx_k} / {win_k} ({pct}%{prompts_note})** - "
            f"recommended limit ({warn_k}) exceeded. {action_md}"
        )
        handoff_msg = (
            f"Context is high ({ctx_k}/{win_k}). Wrap up the current step cleanly, "
            "avoid starting a new stage or audit here, and hand off immediately via "
            f"scripts/sp-handoff.py{model_flag} per references/handoff.md."
        )
        legacy_msg = (
            f"Context is high ({ctx_k}/{win_k}). Wrap up the current step cleanly, "
            "avoid starting a new stage or audit in this chat, and end with Next: Chat: NEW CHAT."
        )
    else:
        bucket = "warn"
        escalate_from = ("warn", "high", "critical")
        action_md = (
            "Finish the active step and hand off before starting the next task."
            if auto_handoff
            else "Start a NEW CHAT (or run /compact) before the next task to avoid Model-Switch Cold overhead."
        )
        user_md = (
            f"**Context: {ctx_k} / {win_k} ({pct}%{prompts_note})** - "
            f"optimal limit ({warn_k}) exceeded. {action_md}"
        )
        handoff_msg = (
            f"Context is at {ctx_k}/{win_k}. Finish the active step cleanly and offer a 1-line handoff "
            f"(or run scripts/sp-handoff.py{model_flag} per references/handoff.md now if starting a new large task)."
        )
        legacy_msg = ""

    if prev_bucket not in escalate_from:
        candidate = handoff_msg if auto_handoff else legacy_msg
        if candidate:
            sys_msg = candidate
            state["ctxNotifiedBucket"] = bucket
            state_changed = True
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
            continue
        if in_fence:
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


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []
    except OSError:
        return []


def _iter_declared_tokens(lines: list[str], pattern: re.Pattern[str], *, strip_parens: bool = False) -> list[str]:
    tokens: list[str] = []
    in_fence = False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence or not (m := pattern.match(line)):
            continue
        raw_val = (m.group(1) or m.group(2) or "").strip()
        if strip_parens:
            raw_val = re.sub(r"\([^)]*\)", " ", raw_val)
        raw_val = re.sub(r"\s+\([^)]*\)\s*$", "", re.sub(r"\s+#.*$", "", raw_val))
        for part in re.split(r"[,;]+", raw_val):
            tokens.extend(part.strip().split())
    return tokens


def parse_declared_mcp_plugins_from_lines(lines: list[str]) -> list[str]:
    """Extract declared MCP plugin slugs from lines outside fenced code blocks."""
    found: list[str] = []
    seen: set[str] = set()
    for tok in _iter_declared_tokens(lines, MCP_LINE_RE, strip_parens=True):
        cleaned = tok.strip("`*'\"()[]{}").lower()
        if cleaned and cleaned not in IGNORED_MCP_TOKENS and MCP_SLUG_RE.match(cleaned) and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return found


def parse_declared_mcp_plugins(agents_md_path: Path) -> list[str]:
    """Extract declared MCP plugin slugs from AGENTS.md outside fenced code blocks."""
    return parse_declared_mcp_plugins_from_lines(_read_lines(agents_md_path))


def parse_declared_required_files(agents_md_path: Path) -> list[str]:
    """Extract safe repo-relative required file paths from AGENTS.md outside fenced blocks."""
    found: list[str] = []
    seen: set[str] = set()
    for tok in _iter_declared_tokens(_read_lines(agents_md_path), REQ_FILES_DECL_RE):
        cleaned = tok.strip("`*'\"[]{}").replace("\\", "/")
        if not cleaned or cleaned.lower() in IGNORED_MCP_TOKENS:
            continue
        if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned) or ".." in Path(cleaned).parts:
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
            name, disabled = read_plugin_meta(child)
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


def _build_session_skeleton(
    payload: dict[str, Any],
    limits: dict[str, Any],
    plugin_root: Path,
) -> str:
    """Build a deterministic prompt-cache-friendly workspace skeleton (<= 600 B)."""
    ws_list = [Path(str(w)) for w in (payload.get("workspacePaths") or []) if w]
    if not ws_list:
        return ""
    ws = ws_list[0]
    if not ws.is_dir():
        return ""
    branch = "no-git"
    dirty = 0
    pending = 0
    try:
        import _sp_waves as waves
        git_info = waves.inspect_git_state(ws)
        if git_info.get("isGit"):
            branch = str(git_info.get("branch") or "detached")
            dirty = int(git_info.get("dirtyCount") or 0)
        plan_path = ws / "docs" / "PLAN.md" if (ws / "docs" / "PLAN.md").is_file() else ws / "PLAN.md"
        if plan_path.is_file():
            pending = len(waves.parse_plan_stages(plan_path))
    except (ImportError, OSError, ValueError):
        pass
    raw_thr = limits.get("heavyPluginSkillThreshold", 8)
    threshold = raw_thr if isinstance(raw_thr, int) and not isinstance(raw_thr, bool) and raw_thr >= 1 else 8
    heavy: list[dict[str, Any]] = []
    try:
        from _sp_harness_audit import detect_unused_heavy_plugins
        heavy = detect_unused_heavy_plugins(ws, plugin_root, threshold=threshold)
    except (ImportError, OSError, ValueError):
        heavy = []
    project_code, _ = parse_project_code(ws / "AGENTS.md")
    head = f"[Session] repo={ws.name} branch={branch} dirty={dirty} pending={pending}"
    if project_code:
        head += f" code={project_code}"
    if heavy:
        names = ", ".join(f"{h['plugin']}({h['skillCount']})" for h in heavy)
        skeleton = f"{head} | heavy-unused={names} (exclude via .agents/plugins.json)"
    else:
        skeleton = head
    raw = skeleton.encode("utf-8")
    if len(raw) <= SESSION_SKELETON_MAX_BYTES:
        return skeleton
    suffix = " ...(.agents/plugins.json)"
    budget = SESSION_SKELETON_MAX_BYTES - len(suffix.encode("utf-8"))
    return raw[:budget].decode("utf-8", errors="ignore").rstrip(" ,|") + suffix


def handle_session_start(
    payload: dict[str, Any],
    policy: dict[str, Any],
    plugin_root: Path,
    is_subagent: bool,
) -> dict[str, Any]:
    """Emit cached workspace skeleton plus MCP/guard/update notices for main sessions."""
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

    upd_reminder = build_update_reminder(plugin_root, limits)
    if upd_reminder:
        md_parts.append(upd_reminder)

    radar_badge = build_unseen_radar_badge(plugin_root)
    if radar_badge:
        md_parts.append(radar_badge)

    for ws_str in dict.fromkeys(str(w) for w in (payload.get("workspacePaths") or []) if w):
        if drift_badge := build_local_drift_badge(Path(ws_str)):
            md_parts.append(drift_badge)

    skeleton = _build_session_skeleton(payload, limits, plugin_root)
    if not skeleton and not md_parts:
        return {}

    sys_msg: dict[str, Any] = {"systemMessage": skeleton}
    if md_parts:
        sys_msg["metadata"] = {"user_markdown": "\n\n".join(md_parts)}
    return {"injectSteps": [{"systemMessage": sys_msg}]}
