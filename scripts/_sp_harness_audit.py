#!/usr/bin/env python3
"""Deterministic self-audit checks for the spec-pipeline plugin against Antigravity ceilings."""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from _sp_common import (  # noqa: E402
    CHECK_RE,
    STAGE_HEADING_RE,
    parse_project_code,
    read_plugin_meta,
    safe_read_text,
    strip_fenced_blocks,
)

RULES_PASS_BYTES = 2048
RULES_FAIL_BYTES = 16384
SKILL_MAX_BYTES = 24000
SKILL_MAX_LINES = 500
SKILL_MAX_DESC_CHARS = 1024
HOOK_MAX_TIMEOUT_SEC = 30
SCRIPT_WARN_LOC = 760
SCRIPT_MAX_LOC = 800
WORKSPACE_RULE_MAX_BYTES = 24000
HEAVY_PLUGIN_SKILL_THRESHOLD = 8
PLUGIN_WORKSPACE_MARKERS: dict[str, tuple[str, ...]] = {
    "cloudflare": ("wrangler.toml", "wrangler.json", "wrangler.jsonc", ".wrangler"),
    "vercel": ("vercel.json", ".vercel"),
    "netlify": ("netlify.toml",),
    "supabase": ("supabase", "supabase/config.toml"),
    "firebase": ("firebase.json", ".firebaserc"),
    "prisma": ("prisma/schema.prisma",),
    "terraform": ("main.tf", ".terraform"),
    "stripe": (".stripe",),
}
WRITE_TOOLS = {"edit_file", "write_file", "run_command"}
KNOWN_TOOLS = {
    "read_file", "edit_file", "write_file", "run_command", "manage_task",
    "send_message", "search_web", "invoke_subagent", "define_subagent",
    "manage_subagents", "call_mcp_tool", "list_resources", "read_resource",
    "ask_question", "ask_custom_permission", "update_focus", "update_steps",
    "schedule", "run_workflow", "search_marketplace", "swarm", "list_plugin_accounts",
}
FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*(?:\n|$)", re.DOTALL)
TOOLS_LIST_RE = re.compile(r"^\s*tools\s*:\s*\[([^\]]*)\]", re.MULTILINE)
DESC_RE = re.compile(r"^\s*description\s*:\s*(.+)$", re.MULTILINE)
RULE_GLOBS_RE = re.compile(r"^\s*globs\s*:\s*(.*)$", re.MULTILINE)
RULE_TRIGGER_RE = re.compile(r"^\s*trigger\s*:\s*[\"']?model_decision[\"']?\s*$", re.MULTILINE)
FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
AGENTS_PLUGIN_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*|`)?(?:Required-MCP|Project-MCP|MCP-Plugins|MCP|Required-Plugins|Plugins)(?:\*\*|`)?\s*:\s*(?:\*\*)?\s*(.+)$",
    re.IGNORECASE,
)


def _parse_frontmatter(text: str) -> str:
    m = FRONTMATTER_RE.match(text)
    return m.group(1) if m else ""


def _check_rules_budget(plugin_root: Path) -> dict[str, Any]:
    rules_path = plugin_root / "rules" / "AGENTS.md"
    if not rules_path.is_file():
        return {"id": "rules-budget", "status": "WARN", "detail": "rules/AGENTS.md missing"}
    size = rules_path.stat().st_size
    if size <= RULES_PASS_BYTES:
        return {"id": "rules-budget", "status": "PASS", "detail": f"rules/AGENTS.md {size} B (<= {RULES_PASS_BYTES} B)"}
    if size <= RULES_FAIL_BYTES:
        return {"id": "rules-budget", "status": "WARN", "detail": f"rules/AGENTS.md {size} B (> {RULES_PASS_BYTES} B soft cap)"}
    return {"id": "rules-budget", "status": "FAIL", "detail": f"rules/AGENTS.md {size} B (> {RULES_FAIL_BYTES} B)"}


def _check_skills_ceilings(plugin_root: Path) -> dict[str, Any]:
    skills_dir = plugin_root / "skills"
    if not skills_dir.is_dir():
        return {"id": "skills-ceilings", "status": "WARN", "detail": "skills/ directory missing"}
    files = sorted(skills_dir.glob("*/SKILL.md"))
    fails: list[str] = []
    warns: list[str] = []
    max_b = max_l = max_d = 0
    for sf in files:
        raw = sf.read_bytes()
        size = len(raw)
        txt = raw.decode("utf-8", errors="replace")
        n_lines = len(txt.splitlines())
        fm = _parse_frontmatter(txt)
        dm = DESC_RE.search(fm)
        desc_len = len(dm.group(1).strip().strip("\"'")) if dm else 0
        max_b = max(max_b, size)
        max_l = max(max_l, n_lines)
        max_d = max(max_d, desc_len)
        name = sf.parent.name
        if size > SKILL_MAX_BYTES:
            fails.append(f"{name}={size}B")
        if n_lines > SKILL_MAX_LINES:
            warns.append(f"{name}={n_lines}L")
        if desc_len > SKILL_MAX_DESC_CHARS:
            warns.append(f"{name}:desc={desc_len}c")
    if fails:
        return {"id": "skills-ceilings", "status": "FAIL", "detail": f"over 24KB cap: {', '.join(fails)}"}
    if warns:
        return {"id": "skills-ceilings", "status": "WARN", "detail": f"over soft cap: {', '.join(warns)}"}
    return {"id": "skills-ceilings", "status": "PASS", "detail": f"{len(files)} skills (max {max_b} B, {max_l} L, desc {max_d} c)"}


def _check_agents(plugin_root: Path) -> dict[str, Any]:
    agents_dir = plugin_root / "agents"
    if not agents_dir.is_dir():
        return {"id": "agents-tools-and-readonly", "status": "PASS", "detail": "no agents/ directory"}
    files = sorted(agents_dir.glob("*.md"))
    fails: list[str] = []
    warns: list[str] = []
    for af in files:
        fm = _parse_frontmatter(af.read_text(encoding="utf-8", errors="replace"))
        tm = TOOLS_LIST_RE.search(fm)
        if not tm:
            continue
        tools = [t.strip().strip("\"'") for t in tm.group(1).split(",") if t.strip()]
        unknown = [t for t in tools if t not in KNOWN_TOOLS]
        if unknown:
            warns.append(f"{af.name}:unknown={','.join(unknown)}")
        if af.name == "sp-cold-eyes.md":
            bad_write = [t for t in tools if t in WRITE_TOOLS]
            if bad_write:
                fails.append(f"{af.name}:write_tools={','.join(bad_write)}")
    if fails:
        return {"id": "agents-tools-and-readonly", "status": "FAIL", "detail": "; ".join(fails)}
    if warns:
        return {"id": "agents-tools-and-readonly", "status": "WARN", "detail": "; ".join(warns)}
    return {"id": "agents-tools-and-readonly", "status": "PASS", "detail": f"{len(files)} agents verified (cold-eyes read-only)"}


def _check_hooks_hygiene(plugin_root: Path) -> dict[str, Any]:
    hooks_path = plugin_root / "hooks.json"
    if not hooks_path.is_file():
        return {"id": "hooks-hygiene", "status": "PASS", "detail": "no hooks.json"}
    try:
        data = json.loads(hooks_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        return {"id": "hooks-hygiene", "status": "FAIL", "detail": f"invalid hooks.json: {exc}"}
    if not isinstance(data, dict):
        return {"id": "hooks-hygiene", "status": "FAIL", "detail": "hooks.json root is not an object"}
    warns: list[str] = []
    handlers = 0

    def _visit_handler(h: dict[str, Any], label: str) -> None:
        nonlocal handlers
        handlers += 1
        timeout = h.get("timeout")
        if isinstance(timeout, (int, float)) and timeout > HOOK_MAX_TIMEOUT_SEC:
            warns.append(f"{label}:timeout={timeout}s")
        cmd = str(h.get("command") or "")
        if "BypassSandbox" in cmd:
            warns.append(f"{label}:BypassSandbox")

    for hook_name, spec in data.items():
        if not isinstance(spec, dict):
            continue
        for ev_name, entries in spec.items():
            if not isinstance(entries, list):
                continue
            for ent in entries:
                if not isinstance(ent, dict):
                    continue
                if isinstance(ent.get("hooks"), list):
                    for sub_h in ent["hooks"]:
                        if isinstance(sub_h, dict):
                            _visit_handler(sub_h, f"{hook_name}.{ev_name}")
                elif "command" in ent:
                    _visit_handler(ent, f"{hook_name}.{ev_name}")

    if warns:
        return {"id": "hooks-hygiene", "status": "WARN", "detail": "; ".join(warns)}
    return {"id": "hooks-hygiene", "status": "PASS", "detail": f"{handlers} hook handlers (timeouts <= {HOOK_MAX_TIMEOUT_SEC}s)"}


def _check_mcp_hygiene(plugin_root: Path, config_dir: Path | None) -> dict[str, Any]:
    candidates: list[Path] = []
    base = config_dir if config_dir is not None else plugin_root.parent.parent
    candidates.append(base / "mcp_config.json")
    plugins_dir = (base / "plugins") if config_dir is not None else plugin_root.parent
    try:
        if plugins_dir.is_dir():
            for child in sorted(plugins_dir.iterdir()):
                if child.is_dir():
                    candidates.append(child / "mcp_config.json")
    except OSError:
        pass

    warns: list[str] = []
    inspected = 0
    for cp in candidates:
        try:
            if not cp.is_file():
                continue
            loaded = json.loads(cp.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(loaded, dict):
            continue
        inspected += 1
        servers = loaded.get("mcpServers")
        if not isinstance(servers, dict):
            continue
        rel_label = cp.parent.name
        for srv_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            if cfg.get("eager") is True:
                warns.append(f"{rel_label}/{srv_name}:eager=true")
            if ("url" in cfg or "httpUrl" in cfg) and "serverUrl" not in cfg:
                warns.append(f"{rel_label}/{srv_name}:legacy_url_key")
            if "serverUrl" in cfg and "timeoutSeconds" not in cfg:
                warns.append(f"{rel_label}/{srv_name}:missing_timeoutSeconds")
            raw_cfg = json.dumps(cfg)
            if "mcp(*)" in raw_cfg:
                warns.append(f"{rel_label}/{srv_name}:wildcard_mcp")

    if inspected == 0:
        return {"id": "mcp-hygiene", "status": "PASS", "detail": "no accessible mcp_config.json (skipped/none)"}
    if warns:
        return {"id": "mcp-hygiene", "status": "WARN", "detail": "; ".join(warns[:6])}
    return {"id": "mcp-hygiene", "status": "PASS", "detail": f"{inspected} mcp_config.json file(s) clean"}


def _check_script_loc(plugin_root: Path) -> dict[str, Any]:
    scripts_dir = plugin_root / "scripts"
    py_files = sorted(scripts_dir.glob("*.py")) if scripts_dir.is_dir() else []
    max_loc = 0
    max_file = ""
    overs: list[str] = []
    near: list[str] = []
    for pf in py_files:
        try:
            loc = len(pf.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
        if loc > max_loc:
            max_loc = loc
            max_file = pf.name
        if loc > SCRIPT_MAX_LOC:
            overs.append(f"{pf.name}={loc}L")
        elif loc > SCRIPT_WARN_LOC:
            near.append(f"{pf.name}={loc}L")
    if overs:
        return {"id": "script-loc-budget", "status": "FAIL", "detail": f"over {SCRIPT_MAX_LOC}L: {', '.join(overs)}"}
    if near:
        return {"id": "script-loc-budget", "status": "WARN", "detail": f"near {SCRIPT_MAX_LOC}L cap: {', '.join(near)}"}
    return {"id": "script-loc-budget", "status": "PASS", "detail": f"{len(py_files)} scripts (max {max_file} {max_loc}L)"}


def _load_plugins_json_sets(workspace_root: Path) -> tuple[set[str], set[str]]:
    """Return (included, excluded) lowercased plugin names from .agents/plugins.json."""
    cfg_path = workspace_root / ".agents" / "plugins.json"
    if not cfg_path.is_file():
        return set(), set()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return set(), set()
    if not isinstance(data, dict):
        return set(), set()

    def _norm(val: Any) -> set[str]:
        if not isinstance(val, list):
            return set()
        return {str(x).strip().lower() for x in val if isinstance(x, str) and x.strip()}

    return _norm(data.get("include")) | _norm(data.get("enabled")), _norm(data.get("exclude")) | _norm(data.get("disabled"))


def _parse_agents_declared_names(workspace_root: Path) -> set[str]:
    agents_md = workspace_root / "AGENTS.md"
    if not agents_md.is_file():
        return set()
    try:
        lines = agents_md.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return set()
    found: set[str] = set()
    in_fence = False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = AGENTS_PLUGIN_LINE_RE.match(line)
        if not m:
            continue
        raw_val = re.sub(r"\s+#.*$", "", m.group(1).strip())
        raw_val = re.sub(r"\([^)]*\)", " ", raw_val)
        for part in re.split(r"[,;]+", raw_val):
            for tok in part.strip().split():
                cleaned = tok.strip("`*'\"()[]{}").lower()
                if cleaned and cleaned not in {"none", "-", "n/a", "na"}:
                    found.add(cleaned)
    return found


def detect_unused_heavy_plugins(
    workspace_root: Path | None,
    plugin_root: Path,
    threshold: int = HEAVY_PLUGIN_SKILL_THRESHOLD,
) -> list[dict[str, Any]]:
    """Flag installed enabled global plugins with >= threshold skills and no workspace marker."""
    if workspace_root is None or not workspace_root.is_dir():
        return []
    plugins_dir = plugin_root.parent
    if not plugins_dir.is_dir():
        return []
    eff_threshold = max(1, int(threshold))
    try:
        self_res = plugin_root.resolve()
        children = sorted(plugins_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return []

    inc_set, exc_set = _load_plugins_json_sets(workspace_root)
    declared_set = _parse_agents_declared_names(workspace_root)
    flagged: list[dict[str, Any]] = []
    for child in children:
        try:
            if not child.is_dir():
                continue
            if child.resolve() == self_res or child.name.lower() == "spec-pipeline":
                continue
            name, disabled = read_plugin_meta(child)
            if disabled:
                continue
            skills_dir = child / "skills"
            skill_count = len(list(skills_dir.glob("*/SKILL.md"))) if skills_dir.is_dir() else 0
            if skill_count < eff_threshold:
                continue
            keys = {child.name.lower(), name.lower()}
            if keys & exc_set or keys & inc_set or keys & declared_set:
                continue
            has_marker = any(
                (workspace_root / rel).exists()
                for k in keys
                for rel in PLUGIN_WORKSPACE_MARKERS.get(k, ())
            )
            if has_marker:
                continue
            flagged.append({
                "plugin": child.name,
                "name": name,
                "skillCount": skill_count,
                "recommendation": f"add \"{child.name}\" to .agents/plugins.json exclude",
            })
        except (OSError, ValueError):
            continue
    flagged.sort(key=lambda item: (-int(item["skillCount"]), str(item["plugin"]).lower()))
    return flagged


def _check_heavy_plugins(
    workspace_root: Path,
    plugin_root: Path,
    threshold: int = HEAVY_PLUGIN_SKILL_THRESHOLD,
) -> dict[str, Any]:
    unused = detect_unused_heavy_plugins(workspace_root, plugin_root, threshold=threshold)
    if not unused:
        return {
            "id": "heavy-unused-plugins",
            "status": "PASS",
            "detail": f"no unused global plugins >= {max(1, int(threshold))} skills",
        }
    parts = [f"{item['plugin']}({item['skillCount']} skills)" for item in unused]
    return {
        "id": "heavy-unused-plugins",
        "status": "WARN",
        "detail": f"unused heavy plugins: {', '.join(parts)}; add to .agents/plugins.json exclude",
    }


def _has_valid_rule_globs(fm: str) -> bool:
    m = RULE_GLOBS_RE.search(fm)
    if not m:
        return False
    inline = m.group(1).strip().strip("\"'[]").strip()
    if inline:
        return True
    after = fm[m.end():].splitlines()
    for ln in after:
        stripped = ln.strip()
        if not stripped:
            continue
        return stripped.startswith("-") and len(stripped[1:].strip()) > 0
    return False


def _check_workspace_rules(workspace_root: Path) -> dict[str, Any]:
    rules_dir = workspace_root / ".agents" / "rules"
    if not rules_dir.is_dir():
        return {"id": "workspace-rules", "status": "PASS", "detail": "no .agents/rules/ directory"}
    files = sorted(rules_dir.glob("*.md"))
    if not files:
        return {"id": "workspace-rules", "status": "PASS", "detail": "0 workspace rule files"}
    fails: list[str] = []
    warns: list[str] = []
    max_b = 0
    for rf in files:
        try:
            raw = rf.read_bytes()
        except OSError as exc:
            warns.append(f"{rf.name}:unreadable={exc}")
            continue
        size = len(raw)
        max_b = max(max_b, size)
        if size > WORKSPACE_RULE_MAX_BYTES:
            fails.append(f"{rf.name}={size}B(>{WORKSPACE_RULE_MAX_BYTES}B)")
        txt = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        if not txt.startswith("---"):
            warns.append(f"{rf.name}:missing_frontmatter")
            continue
        fm = _parse_frontmatter(txt)
        if not fm:
            warns.append(f"{rf.name}:malformed_frontmatter")
            continue
        if not (_has_valid_rule_globs(fm) or RULE_TRIGGER_RE.search(fm)):
            warns.append(f"{rf.name}:missing_globs_or_model_decision")
    if fails:
        return {"id": "workspace-rules", "status": "FAIL", "detail": "; ".join(fails + warns)}
    if warns:
        return {"id": "workspace-rules", "status": "WARN", "detail": "; ".join(warns)}
    return {"id": "workspace-rules", "status": "PASS", "detail": f"{len(files)} workspace rule file(s) valid (max {max_b} B)"}


def run_harness_audit(
    plugin_root: Path,
    config_dir: Path | None = None,
    workspace_root: Path | None = None,
    heavy_plugin_threshold: int = HEAVY_PLUGIN_SKILL_THRESHOLD,
) -> dict[str, Any]:
    checks = [
        _check_rules_budget(plugin_root),
        _check_skills_ceilings(plugin_root),
        _check_agents(plugin_root),
        _check_hooks_hygiene(plugin_root),
        _check_mcp_hygiene(plugin_root, config_dir=config_dir),
        _check_script_loc(plugin_root),
    ]
    if workspace_root is not None:
        checks.append(_check_workspace_rules(workspace_root))
        checks.append(_check_heavy_plugins(workspace_root, plugin_root, threshold=heavy_plugin_threshold))
    return {
        "checks": checks,
        "passCount": sum(1 for c in checks if c["status"] == "PASS"),
        "warnCount": sum(1 for c in checks if c["status"] == "WARN"),
        "failCount": sum(1 for c in checks if c["status"] == "FAIL"),
    }


LOOPBACK_ADDR_RE = re.compile(r"^(\[::1\]|localhost|127\.0\.0\.1):([0-9]{1,5})$", re.IGNORECASE)
AVAILABLE_MODELS_RE = re.compile(r"(?:available|valid|supported|allowed)\s+models?\s*(?:are|:|=)\s*(.+)", re.IGNORECASE | re.DOTALL)
TRAILING_ERROR_ID_RE = re.compile(r"(?:\s*[\(\[]\s*(?:error|request|trace|correlation)\s*[-_ ]?id\s*:[^\)\]]*[\)\]]|\s*[;,]?\s*\b(?:error|request|trace|correlation)\s*[-_ ]?id\s*:.*)\.?\s*$", re.IGNORECASE)
TRACKER_DEPLOY_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Deploy(?::\*\*|\*\*:)|`Tracker-Deploy(?::`|`:)|Tracker-Deploy:)\s*`?([A-Za-z0-9_-]+)`?"
)
GUARD_STATE_MAX_AGE_DAYS = 30
PROBE_SENTINEL_MODEL = "__sp_invalid_model_probe__"


def _scrub(text: str, secret: str) -> str:
    return text.replace(secret, "[REDACTED]") if secret else text


def _validate_loopback_addr(raw: str) -> str:
    if not raw or raw != raw.strip() or any(ch.isspace() for ch in raw) or "://" in raw or any(ch in raw for ch in ("/", "?", "#", "@")):
        return ""
    m = LOOPBACK_ADDR_RE.match(raw)
    if not m or str(int(m.group(2))) != m.group(2) or not (1 <= int(m.group(2)) <= 65535):
        return ""
    return f"{'localhost' if m.group(1).lower() == 'localhost' else m.group(1)}:{int(m.group(2))}"


def _extract_available_models(raw_body: str) -> list[str]:
    text = raw_body.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        containers = [parsed, *(d for d in (parsed.get("details") or []) if isinstance(d, dict))] if isinstance(parsed.get("details"), list) else [parsed]
        for obj in containers:
            for key in ("availableModels", "available_models", "validModels", "valid_models", "models"):
                val = obj.get(key)
                if isinstance(val, list) and val and all(isinstance(x, str) for x in val):
                    return list(dict.fromkeys(x.strip() for x in val if x.strip()))
        for key in ("message", "error", "detail"):
            if isinstance((val := parsed.get(key)), str) and val.strip():
                text = val.strip()
                break
    if not (m := AVAILABLE_MODELS_RE.search(text)):
        return []
    tail = m.group(1).strip()
    if tail.startswith("[") and "]" in tail:
        bracket = tail[: tail.index("]") + 1]
        try:
            if isinstance((arr := json.loads(bracket)), list):
                return list(dict.fromkeys(str(x).strip() for x in arr if str(x).strip()))
        except ValueError:
            tail = bracket[1:-1].strip()
    line = TRAILING_ERROR_ID_RE.sub("", tail.splitlines()[0].strip().split(". ", 1)[0].strip()).strip()
    tokens = [re.sub(r"^(?:and|or)\s+", "", p.strip(), flags=re.IGNORECASE).strip("`'\" .") for p in re.split(r"[,;]+", line)]
    return list(dict.fromkeys(t for t in tokens if t))


def check_live_models(
    plugin_root: Path, data_dir: Path | None = None, ls_address: str = "", csrf_token: str = "", timeout: float = 5.0
) -> dict[str, Any]:
    """Compare configured limits.models and limits.modelRegistry against live CreateConversation."""
    from _sp_session_hooks import load_model_registry, load_raw_model_limits

    token = csrf_token.strip() or os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    raw_addr = ls_address.strip() or os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    base: dict[str, Any] = {
        "id": "live-models", "status": "SKIP", "reachable": False, "drift": False, "configuredModels": {},
        "availableModels": [], "staleModels": [], "staleRegistry": [], "missingFromRegistry": [], "detail": "",
    }
    try:
        models = load_raw_model_limits(plugin_root, data_dir=data_dir)
        registry = load_model_registry(plugin_root, data_dir=data_dir)
    except ValueError as exc:
        base.update({"status": "FAIL", "drift": True, "detail": _scrub(str(exc), token)})
        return base
    base["configuredModels"] = dict(models)
    if not raw_addr:
        base["detail"] = "ANTIGRAVITY_LS_ADDRESS not set; skipped live model check"
        return base
    if not (addr := _validate_loopback_addr(raw_addr)):
        base["detail"] = _scrub(f"Invalid loopback ls_address {raw_addr!r}; skipped live model check", token)
        return base

    req = urllib.request.Request(
        f"http://{addr}/product.v1.ConversationService/CreateConversation",
        data=json.dumps({"title": "sp-model-probe", "model": PROBE_SENTINEL_MODEL, "prompt": [{"text": "probe"}]}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Connect-Protocol-Version": "1", "x-antigravity-csrf-token": token},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_body, err_code = resp.read().decode("utf-8", errors="replace"), 0
    except urllib.error.HTTPError as exc:
        try:
            resp_body = exc.read().decode("utf-8", errors="replace")
        except (OSError, ValueError):
            resp_body = ""
        err_code = exc.code
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        base["detail"] = _scrub(f"CreateConversation unreachable at {addr}: {exc}", token)
        return base

    base["reachable"] = True
    avail_clean = [_scrub(m, token) for m in _extract_available_models(_scrub(resp_body, token)) if m.strip()]
    if not avail_clean:
        msg = f"HTTP {err_code} returned no parseable available model list" if err_code else "CreateConversation response contained no parseable available model list"
        base["detail"] = _scrub(msg, token)
        return base

    avail_set = set(avail_clean)
    valid_names: frozenset[str] = registry["validDisplayNames"]
    slug_map: dict[str, str] = registry["handoffSlugMap"]
    stale_models = [
        f"{role}={val_s} ({slug_map.get(val_s, '') or 'unmapped'})"
        for role, val in sorted(models.items())
        if (val_s := val.strip() if isinstance(val, str) else str(val)) not in avail_set and slug_map.get(val_s, "") not in avail_set
    ]
    all_reg_keys = sorted(valid_names) + [k for k in sorted(slug_map) if k not in valid_names]
    stale_registry = [
        f"{d} ({slug_map[d]})" if d in slug_map else d
        for d in all_reg_keys
        if d not in avail_set and slug_map.get(d, "") not in avail_set
    ]
    configured_tokens = set(valid_names) | set(slug_map.values())
    missing_from_registry = sorted(m for m in avail_set if m not in configured_tokens)
    drift = bool(stale_models or stale_registry or missing_from_registry)
    status = "FAIL" if stale_models else ("WARN" if (stale_registry or missing_from_registry) else "PASS")
    parts = [p for p in (
        f"stale limits.models: {', '.join(stale_models)}" if stale_models else "",
        f"stale registry: {', '.join(stale_registry)}" if stale_registry else "",
        f"missing from registry: {', '.join(missing_from_registry)}" if missing_from_registry else "",
    ) if p]
    base.update({
        "status": status, "drift": drift, "availableModels": avail_clean, "staleModels": stale_models,
        "staleRegistry": stale_registry, "missingFromRegistry": missing_from_registry,
        "detail": _scrub("; ".join(parts) if parts else f"{len(avail_clean)} live model(s) match configured registry", token),
    })
    return base


def prune_stale_guard_states(
    data_dir: Path, plugin_root: Path, max_age_days: int = GUARD_STATE_MAX_AGE_DAYS, now: float | None = None
) -> dict[str, Any]:
    """Delete guard-state-*.json/.lock and guard/*.json/.lock older than max_age_days in data_dir."""
    from _sp_radar import REAL_PLUGIN_ROOT

    eff_days = max(1, int(max_age_days))
    empty: dict[str, Any] = {
        "dataDir": str(data_dir), "maxAgeDays": eff_days, "deletedCount": 0,
        "keptCount": 0, "deleted": [], "errors": [], "skipped": False,
    }
    try:
        base = data_dir.expanduser().resolve()
        empty["dataDir"] = str(base)
        blocked_roots = (plugin_root.resolve(), REAL_PLUGIN_ROOT.resolve())
    except OSError as exc:
        empty["errors"] = [str(exc)]
        return empty
    if any(base == r or r in base.parents for r in blocked_roots):
        empty.update({"skipped": True, "reason": "refusing to prune inside plugin root"})
        return empty
    try:
        if not base.is_dir():
            return empty
        candidates = list(base.glob("guard-state-*.json")) + list(base.glob("guard-state-*.lock"))
        if (guard_sub := base / "guard").is_dir() and not guard_sub.is_symlink():
            candidates.extend(list(guard_sub.glob("*.json")) + list(guard_sub.glob("*.lock")))
    except OSError as exc:
        empty["errors"] = [str(exc)]
        return empty
    cutoff = (time.time() if now is None else float(now)) - (eff_days * 86400)
    deleted: list[str] = []
    errors: list[str] = []
    kept, seen = 0, set()
    for cand in candidates:
        if cand in seen:
            continue
        seen.add(cand)
        try:
            if cand.is_symlink() or not cand.is_file() or base not in (res := cand.resolve()).parents:
                continue
            if cand.stat().st_mtime < cutoff:
                cand.unlink()
                deleted.append(res.relative_to(base).as_posix())
            else:
                kept += 1
        except OSError as exc:
            errors.append(f"{cand.name}: {exc}")
    empty.update({"deletedCount": len(deleted), "keptCount": kept, "deleted": sorted(deleted), "errors": errors})
    return empty


def _is_repo_dir(d: Path) -> bool:
    return (d / ".git").exists() or (d / "AGENTS.md").is_file() or (d / "docs" / "PLAN.md").is_file() or (d / "PLAN.md").is_file()


def _read_plan_status(repo_dir: Path) -> dict[str, Any]:
    for rel in ("docs/PLAN.md", "PLAN.md"):
        if not (pp := repo_dir / rel).is_file():
            continue
        text, _ = safe_read_text(pp)
        if text is None:
            return {"exists": True, "path": rel, "done": 0, "pending": 0, "total": 0, "status": "unreadable"}
        done = pending = 0
        for _, line in strip_fenced_blocks(text.splitlines()):
            if STAGE_HEADING_RE.match(line) and (cm := CHECK_RE.search(line)):
                if cm.group(1).lower() == "x":
                    done += 1
                else:
                    pending += 1
        total = done + pending
        return {"exists": True, "path": rel, "done": done, "pending": pending, "total": total, "status": "empty" if total == 0 else ("complete" if pending == 0 else "in-progress")}
    return {"exists": False, "path": "", "done": 0, "pending": 0, "total": 0, "status": "none"}


def collect_portfolio_report(roots: list[Path] | None = None) -> dict[str, Any]:
    """Read-only portfolio report across local repositories (zero writes, zero subprocesses)."""
    from _sp_radar import detect_local_deploy_drift
    from _sp_waves import detect_gate_commands

    if roots:
        eff_roots = [r.expanduser() for r in roots]
    else:
        try:
            list((parent := Path.cwd().parent).iterdir())
            eff_roots = [parent]
        except OSError:
            eff_roots = [Path.cwd()]

    discovered: dict[Path, Path] = {}
    for root in eff_roots:
        try:
            if not (res_root := root.resolve()).is_dir():
                continue
            if _is_repo_dir(res_root):
                discovered[res_root] = res_root
                continue
            for child in res_root.iterdir():
                if not child.name.startswith(".") and not child.is_symlink() and child.is_dir() and _is_repo_dir(child):
                    discovered[child.resolve()] = child.resolve()
        except OSError:
            continue

    repos: list[dict[str, Any]] = []
    for repo_dir in sorted(discovered.values(), key=lambda p: (p.name.lower(), str(p))):
        agents_path = repo_dir / "AGENTS.md"
        has_agents = agents_path.is_file()
        project_code, code_err = parse_project_code(agents_path)
        tracker_deploy = ""
        if has_agents and (text := safe_read_text(agents_path)[0]):
            for _, line in strip_fenced_blocks(text.splitlines()):
                if (m := TRACKER_DEPLOY_RE.match(line)):
                    tracker_deploy = m.group(1)
                    break
        gate_info = detect_gate_commands(repo_dir, allow_subprocess=False)
        issues = [i for i in (code_err, "missing AGENTS.md" if not has_agents else "", "missing Gate-Full" if not gate_info.get("full") else "") if i]
        repos.append({
            "name": repo_dir.name, "path": str(repo_dir), "hasAgentsMd": has_agents, "projectCode": project_code,
            "projectCodeError": code_err or "", "trackerDeploy": tracker_deploy,
            "localDeploy": detect_local_deploy_drift(repo_dir),
            "gates": {"source": str(gate_info.get("source") or "none"), "fast": list(gate_info.get("fast") or []), "full": list(gate_info.get("full") or [])},
            "plan": _read_plan_status(repo_dir), "issues": issues,
        })
    return {"scannedRoots": [str(r) for r in eff_roots], "repoCount": len(repos), "repos": repos}


def format_model_check_markdown(rep: dict[str, Any]) -> str:
    lines = ["## Live Model Drift Check", f"- [{rep.get('status', 'SKIP')}] `live-models`: {rep.get('detail', '')}"]
    for label, key in (("Stale `limits.models`", "staleModels"), ("Stale `limits.modelRegistry`", "staleRegistry"), ("Missing from `limits.modelRegistry`", "missingFromRegistry")):
        if (items := rep.get(key) or []):
            lines.append(f"- {label}: " + ", ".join(f"`{it}`" for it in items))
    return "\n".join(lines)


def format_portfolio_markdown(rep: dict[str, Any]) -> str:
    from _sp_radar import format_local_drift_cell

    lines = [
        f"## Portfolio Status (n={rep.get('repoCount', 0)})",
        "| Repo | Project-Code | Tracker-Deploy | Installed | Gate-Fast | Gate-Full | PLAN.md | Issues |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in rep.get("repos") or []:
        code = r.get("projectCode") or ("INVALID" if r.get("projectCodeError") else "-")
        gates = r.get("gates") or {}
        plan = r.get("plan") or {}
        plan_str = f"{plan.get('done', 0)}/{plan.get('total', 0)} ({plan.get('status', 'none')})" if plan.get("exists") else "none"
        lines.append(f"| `{r['name']}` | `{code}` | `{r.get('trackerDeploy') or '-'}` | {format_local_drift_cell(r.get('localDeploy'))} | {'ok' if gates.get('fast') else '-'} | {'ok' if gates.get('full') else '-'} | {plan_str} | {'; '.join(r.get('issues') or []) or '-'} |")
    return "\n".join(lines)
