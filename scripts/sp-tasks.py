#!/usr/bin/env python3
"""Per-repo GitHub Issues tracker CLI for spec-pipeline (gh CLI with REST 403 fallback)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import parse_project_code  # noqa: E402

TRACKER_REPO_RE = re.compile(r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Repo(?::\*\*|\*\*:)|Tracker-Repo:)\s*`?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`?")
TRACKER_DEPLOY_RE = re.compile(r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Deploy(?::\*\*|\*\*:)|Tracker-Deploy:)\s*`?([A-Za-z0-9_-]+)`?")
GITHUB_SSH_RE = re.compile(r"^(?:ssh://)?git@github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", re.I)
GITHUB_HTTPS_RE = re.compile(r"^https?://(?:[^@/]+@)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", re.I)
TASK_NUM_RE = re.compile(r"^#?(\d+)$")
STAGE_HEAD_RE = re.compile(r"^#{1,4}\s+(Stage-[A-Za-z0-9_.-]+)\s*\[\s*\]\s*(.*)$", re.I)
STAGE_REF_RE = re.compile(r"(?i)\bstage[-\s]?(\d+)\b")
FILE_SLUG_RE = re.compile(r"\b[a-zA-Z0-9_-]+\.(?:php|js|ts|tsx|jsx|py|sh|md|json|css|sql)\b")
TOKEN_RE = re.compile(r"[a-z0-9]+")
STOP_TOKENS = {"the", "and", "for", "with", "from", "into", "that", "this", "all", "new", "fix", "add", "update"}
META_PATTERNS = {k: re.compile(p) for k, p in (("ref", r"(?im)^\s*Ref:\s*(.+?)\s*$"), ("due", r"(?im)^\s*Due:\s*(.+?)\s*$"), ("legacyId", r"(?im)^\s*Legacy-ID:\s*([A-Za-z0-9_-]+)\s*$"))}

PRIORITIES = ("P0", "P1", "P2")
STATUSES = ("To Do", "In Progress", "Staging", "Done", "Blocked")
OWNERS = ("Agent", "Manual", "Client")
DEPLOY_MODES = ("standard", "manual-staging-prod")
STATUS_LABEL_MAP = {"In Progress": "status:in-progress", "Staging": "status:staging", "Blocked": "status:blocked"}
LABEL_TO_STATUS = {v: k for k, v in STATUS_LABEL_MAP.items()}
STATUS_LABELS = tuple(STATUS_LABEL_MAP.values())
OWNER_LABEL_MAP = {"Agent": "owner:agent", "Manual": "owner:manual", "Client": "owner:client"}
LABEL_TO_OWNER = {v: k for k, v in OWNER_LABEL_MAP.items()}
OWNER_LABELS = tuple(OWNER_LABEL_MAP.values())
LABEL_SPECS = (
    ("P0", "B60205", "Critical priority"), ("P1", "D93F0B", "High priority"), ("P2", "FBCA04", "Normal priority"),
    ("status:in-progress", "0E8A16", "Task is actively in progress"), ("status:staging", "1D76DB", "Task is deployed to staging"),
    ("status:blocked", "5319E7", "Task is blocked"), ("owner:agent", "0052CC", "Owned by agent"),
    ("owner:manual", "C5DEF5", "Owned by developer/operator"), ("owner:client", "D4C5F9", "Owned by client/stakeholder"),
)
DEFAULT_GH_PLUGIN_REL = Path(".gemini") / "config" / "plugins" / "github" / "skills" / "github" / "scripts" / ("gh.cmd" if os.name == "nt" else "gh")
ISSUE_JSON_FIELDS = "number,title,state,labels,body,url,updatedAt"
AUTH_ERROR_TOKENS = ("gh auth login", "gh_token", "not logged into any github")
SANDBOX_AUTH_HINT = (
    " (Antigravity injects GH_TOKEN only into top-level plugin gh calls, not python3 child processes. "
    "Pipe top-level gh JSON via '--input -' for reads or pass '--emit-gh' for writes.)"
)


def _norm_tokens(text: str) -> set[str]:
    return {t for t in TOKEN_RE.findall(text.lower()) if len(t) >= 3 and t not in STOP_TOKENS}


def _norm_text(text: str) -> str:
    return " ".join(TOKEN_RE.findall(text.lower()))


def resolve_gh_bin(override: str | None = None) -> str:
    """Resolve gh launcher: explicit flag -> SP_GH_BIN -> github plugin script -> PATH."""
    if override and override.strip():
        return override.strip()
    if (env_bin := os.environ.get("SP_GH_BIN", "").strip()):
        return env_bin
    plugin_gh = Path.home() / DEFAULT_GH_PLUGIN_REL
    if plugin_gh.is_file():
        return str(plugin_gh)
    return shutil.which("gh") or "gh"


def parse_github_remote(url: str) -> str:
    """Extract owner/repo from SSH or HTTPS GitHub remote URL."""
    raw = url.strip()
    for pat in (GITHUB_SSH_RE, GITHUB_HTTPS_RE):
        if (m := pat.match(raw)):
            return m.group(1)
    return ""


def read_repo_meta(repo: Path | None) -> tuple[str, str, str]:
    """Read optional Tracker-Repo, Tracker-Deploy, and Project-Code from AGENTS.md."""
    if repo is None or not (agents := repo / "AGENTS.md").is_file():
        return "", "", ""
    slug, deploy = "", ""
    for line in agents.read_text(encoding="utf-8", errors="replace").splitlines():
        if not slug and (m := TRACKER_REPO_RE.match(line)):
            slug = m.group(1)
        if not deploy and (m := TRACKER_DEPLOY_RE.match(line)):
            deploy = m.group(1)
    project_code, _ = parse_project_code(agents)
    return slug, deploy, project_code


def _git_origin_slug(repo: Path | None) -> str:
    if repo is None or not repo.is_dir():
        return ""
    try:
        proc = subprocess.run(["git", "-C", str(repo), "remote", "get-url", "origin"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return parse_github_remote(proc.stdout) if proc.returncode == 0 else ""


def resolve_repo_and_deploy(repo_dir: Path | None, repo_slug_override: str, mock_data: Path | None) -> tuple[str, str, str]:
    """Resolve (owner/repo, deploy_mode, project_code) from flags, AGENTS.md, git origin, or mock fallback."""
    effective_dir = repo_dir if repo_dir is not None else (Path.cwd() if not repo_slug_override else None)
    meta_slug, meta_deploy, project_code = read_repo_meta(effective_dir)
    deploy = meta_deploy if meta_deploy in DEPLOY_MODES else "standard"
    if repo_slug_override.strip():
        return repo_slug_override.strip(), deploy, project_code
    if meta_slug:
        return meta_slug, deploy, project_code
    if (origin_slug := _git_origin_slug(effective_dir)):
        return origin_slug, deploy, project_code
    if mock_data is not None:
        return "mock/repo", deploy, project_code
    raise RuntimeError("Could not determine GitHub repository (owner/repo). Run inside a repo with a GitHub origin remote, set 'Tracker-Repo: owner/repo' in AGENTS.md, or pass --repo-slug / -R.")


def parse_task_number(raw: str) -> int:
    m = TASK_NUM_RE.match(raw.strip())
    if not m or (num := int(m.group(1))) <= 0:
        raise RuntimeError(f"Invalid issue/task ID {raw!r}; expected #<N> or <N>")
    return num


def _validate_enum(val: str, allowed: tuple[str, ...], label: str) -> None:
    if val not in allowed:
        raise RuntimeError(f"Invalid {label} {val!r}; allowed: {', '.join(allowed)}")


def _extract_label_names(raw_labels: Any) -> list[str]:
    if not isinstance(raw_labels, list):
        return []
    out: list[str] = []
    for item in raw_labels:
        name = item if isinstance(item, str) else (str(item.get("name") or "") if isinstance(item, dict) else "")
        if name.strip():
            out.append(name.strip())
    return out


def parse_body_meta(body: str) -> dict[str, str]:
    """Extract Ref, Due, Legacy-ID header lines and remaining Notes from an issue body."""
    meta = {"ref": "", "due": "", "legacyId": ""}
    rest: list[str] = []
    in_header = True
    for line in (body or "").replace("\r\n", "\n").split("\n"):
        if in_header:
            if not line.strip():
                if any(meta.values()):
                    in_header = False
                continue
            matched = False
            for key, pat in META_PATTERNS.items():
                if not meta[key] and (m := pat.match(line)):
                    meta[key] = m.group(1).strip()
                    matched = True
                    break
            if matched:
                continue
            in_header = False
        rest.append(line)
    return {**meta, "notes": "\n".join(rest).strip()}


def format_issue_body(ref: str = "", due: str = "", legacy_id: str = "", notes: str = "") -> str:
    header = [f"{k}: {v.strip()}" for k, v in (("Ref", ref), ("Due", due), ("Legacy-ID", legacy_id)) if v.strip()]
    clean_notes = notes.strip()
    if header and clean_notes:
        return "\n".join(header) + "\n\n" + clean_notes
    return "\n".join(header) if header else clean_notes


def normalize_issue(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize gh issue JSON (CLI or REST) into a uniform task record."""
    num = int(raw.get("number") or 0)
    state = str(raw.get("state") or "OPEN").upper()
    labels = _extract_label_names(raw.get("labels"))
    lower = {lbl.lower() for lbl in labels}
    upper = {lbl.upper() for lbl in labels}
    status = "Done" if state == "CLOSED" else next((st for lb, st in LABEL_TO_STATUS.items() if lb in lower), "To Do")
    priority = next((p for p in PRIORITIES if p in upper), "")
    owner = next((o for lb, o in LABEL_TO_OWNER.items() if lb in lower), "")
    body = str(raw.get("body") or "")
    meta = parse_body_meta(body)
    return {
        "number": num, "taskId": f"#{num}", "title": str(raw.get("title") or "").strip(), "state": state,
        "priority": priority, "status": status, "owner": owner, "labels": labels,
        **meta, "body": body, "url": str(raw.get("url") or raw.get("html_url") or ""),
        "updatedAt": str(raw.get("updatedAt") or raw.get("updated_at") or ""),
    }


def _run_gh(gh_bin: str, args: list[str], stdin_text: str | None = None, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run([gh_bin, *args], input=stdin_text, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise RuntimeError(f"gh CLI not found ({gh_bin}). Install GitHub CLI or connect the GitHub plugin.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"gh command timed out after {timeout}s: {' '.join(args[:4])}") from exc


def is_graphql_403(stderr: str, stdout: str = "") -> bool:
    """Detect GraphQL write HTTP 403 errors that warrant REST API fallback."""
    text = f"{stderr}\n{stdout}".lower()
    return "403" in text and any(tok in text for tok in ("graphql", "forbidden", "http 403", "resource not accessible", "not allowed"))


def is_gh_auth_error(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in AUTH_ERROR_TOKENS)


def _err_msg(proc: subprocess.CompletedProcess[str]) -> str:
    msg = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
    return f"{msg}{SANDBOX_AUTH_HINT}" if is_gh_auth_error(msg) else msg


def _shell_cmd(argv: list[str], stdin_json: dict[str, Any] | None = None) -> dict[str, Any]:
    cmd = shlex.join(argv)
    if stdin_json is None:
        return {"argv": argv, "command": cmd}
    payload = json.dumps(stdin_json, ensure_ascii=False)
    delim = "SP_EOF"
    while delim in payload:
        delim += "_X"
    return {"argv": argv, "command": f"{cmd} <<'{delim}'\n{payload}\n{delim}", "stdinJson": stdin_json}


def plan_init_labels(gh_bin: str, repo_slug: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name, color, desc in LABEL_SPECS:
        payload = {"name": name, "color": color, "description": desc}
        enc = urllib.parse.quote(name, safe="")
        primary = _shell_cmd([gh_bin, "label", "create", name, "--force", "--color", color, "--description", desc, "-R", repo_slug])
        out.append({
            "name": name, **primary,
            "restFallback": _shell_cmd([gh_bin, "api", "-X", "POST", f"repos/{repo_slug}/labels", "--input", "-"], payload),
            "restPatchFallback": _shell_cmd([gh_bin, "api", "-X", "PATCH", f"repos/{repo_slug}/labels/{enc}", "--input", "-"], payload),
        })
    return out


def plan_create_issue(gh_bin: str, repo_slug: str, title: str, body: str, labels: list[str]) -> dict[str, Any]:
    argv = [gh_bin, "issue", "create", "-R", repo_slug, "--title", title, "--body", body]
    for lbl in labels:
        argv.extend(["--label", lbl])
    rest = _shell_cmd([gh_bin, "api", "-X", "POST", f"repos/{repo_slug}/issues", "--input", "-"], {"title": title, "body": body, "labels": labels})
    return {**_shell_cmd(argv), "labels": labels, "restFallback": rest}


def plan_update_issue(
    gh_bin: str, repo_slug: str, number: int, *, title: str | None = None, body: str | None = None,
    add_labels: list[str] | None = None, remove_labels: list[str] | None = None,
    final_labels: list[str] | None = None, reopen: bool = False, closing: bool = False, reason: str = "completed",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cmds: list[dict[str, Any]] = []
    rest_body: dict[str, Any] = {}
    if reopen:
        rest_body["state"] = "open"
        cmds.append(_shell_cmd([gh_bin, "issue", "reopen", str(number), "-R", repo_slug]))
    if title is not None:
        rest_body["title"] = title
    if body is not None:
        rest_body["body"] = body
    if final_labels is not None:
        rest_body["labels"] = final_labels
    e_argv = [gh_bin, "issue", "edit", str(number), "-R", repo_slug]
    for flag, val in (("--title", title), ("--body", body)):
        if val is not None:
            e_argv.extend([flag, val])
    for lbl in add_labels or []:
        e_argv.extend(["--add-label", lbl])
    for lbl in remove_labels or []:
        e_argv.extend(["--remove-label", lbl])
    if len(e_argv) > 6:
        cmds.append(_shell_cmd(e_argv))
    if closing:
        rest_body.update({"state": "closed", "state_reason": reason})
        c_argv = [gh_bin, "issue", "close", str(number), "-R", repo_slug] + (["--reason", reason.replace("_", " ")] if reason else [])
        cmds.append(_shell_cmd(c_argv))
    rest = _shell_cmd([gh_bin, "api", "-X", "PATCH", f"repos/{repo_slug}/issues/{number}", "--input", "-"], rest_body)
    return cmds, rest


def _load_input_issues(mock_data: Path | str) -> list[dict[str, Any]]:
    raw_text = sys.stdin.read() if str(mock_data) == "-" else Path(mock_data).read_text(encoding="utf-8")
    raw_obj = json.loads(raw_text.strip() or "[]")
    if isinstance(raw_obj, dict):
        if isinstance(raw_obj.get("issues"), list):
            items = raw_obj["issues"]
        elif raw_obj.get("number"):
            items = [raw_obj]
        else:
            raise RuntimeError(f"Invalid issues JSON input ({mock_data})")
    elif isinstance(raw_obj, list):
        items = raw_obj
    else:
        raise RuntimeError(f"Invalid issues JSON input ({mock_data})")
    return [normalize_issue(it) for it in items if isinstance(it, dict)]


def fetch_issues(gh_bin: str, repo_slug: str, state: str = "all", limit: int = 500, mock_data: Path | str | None = None) -> list[dict[str, Any]]:
    """Fetch normalized issues from stdin/file JSON or gh issue list."""
    if mock_data is not None and str(mock_data) != "":
        out = _load_input_issues(mock_data)
        return ([it for it in out if it["state"] == state.upper()] if state != "all" else out)[:limit]
    proc = _run_gh(gh_bin, ["issue", "list", "-R", repo_slug, "--state", state, "--limit", str(limit), "--json", ISSUE_JSON_FIELDS])
    if proc.returncode != 0:
        raise RuntimeError(f"gh issue list failed ({repo_slug}): {_err_msg(proc)}")
    raw_list = json.loads(proc.stdout.strip() or "[]")
    return [normalize_issue(it) for it in raw_list if isinstance(it, dict)] if isinstance(raw_list, list) else []


def fetch_issue(gh_bin: str, repo_slug: str, number: int, mock_data: Path | str | None = None) -> dict[str, Any]:
    if mock_data is not None and str(mock_data) != "":
        for it in _load_input_issues(mock_data):
            if it["number"] == number:
                return it
        raise RuntimeError(f"Issue not found: #{number}")
    proc = _run_gh(gh_bin, ["issue", "view", str(number), "-R", repo_slug, "--json", ISSUE_JSON_FIELDS])
    if proc.returncode != 0:
        raise RuntimeError(f"gh issue view #{number} failed ({repo_slug}): {_err_msg(proc)}")
    raw = json.loads(proc.stdout.strip() or "{}")
    if not isinstance(raw, dict) or not raw.get("number"):
        raise RuntimeError(f"Issue not found: #{number}")
    return normalize_issue(raw)


def init_labels(gh_bin: str, repo_slug: str) -> dict[str, Any]:
    """Idempotently create or update the 9 standard tracker labels."""
    ensured: list[str] = []
    via_rest: list[str] = []
    for p in plan_init_labels(gh_bin, repo_slug):
        name, payload = p["name"], json.dumps(p["restFallback"]["stdinJson"])
        proc = _run_gh(gh_bin, p["argv"][1:])
        if proc.returncode == 0:
            ensured.append(name)
            continue
        if not is_graphql_403(proc.stderr, proc.stdout):
            raise RuntimeError(f"gh label create failed for {name!r}: {_err_msg(proc)}")
        r_post = _run_gh(gh_bin, p["restFallback"]["argv"][1:], stdin_text=payload)
        if r_post.returncode != 0:
            if "422" not in f"{r_post.stderr}\n{r_post.stdout}" and "already_exists" not in f"{r_post.stderr}\n{r_post.stdout}":
                raise RuntimeError(f"REST label create failed for {name!r}: {_err_msg(r_post)}")
            r_patch = _run_gh(gh_bin, p["restPatchFallback"]["argv"][1:], stdin_text=payload)
            if r_patch.returncode != 0:
                raise RuntimeError(f"REST label update failed for {name!r}: {_err_msg(r_patch)}")
        ensured.append(name)
        via_rest.append(name)
    return {"repo": repo_slug, "labels": ensured, "viaRest": via_rest}


def build_labels(priority: str, status: str, owner: str) -> list[str]:
    return [x for x in (priority, STATUS_LABEL_MAP.get(status, ""), OWNER_LABEL_MAP.get(owner, "")) if x]


def _parse_created_issue(stdout: str) -> tuple[int, str]:
    text = stdout.strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return int(obj.get("number") or 0), str(obj.get("html_url") or obj.get("url") or "")
        except ValueError:
            pass
    return (int(m.group(1)), m.group(0)) if (m := re.search(r"https?://github\.com/[^\s]+/issues/(\d+)", text)) else (0, text)


def create_issue(gh_bin: str, repo_slug: str, title: str, body: str, labels: list[str]) -> dict[str, Any]:
    """Create a GitHub Issue via gh CLI, falling back to REST API on GraphQL HTTP 403."""
    plan = plan_create_issue(gh_bin, repo_slug, title, body, labels)
    proc = _run_gh(gh_bin, plan["argv"][1:])
    if proc.returncode == 0:
        num, url = _parse_created_issue(proc.stdout)
        return {"number": num, "taskId": f"#{num}" if num else "", "url": url, "labels": labels, "via": "cli"}
    if not is_graphql_403(proc.stderr, proc.stdout):
        raise RuntimeError(f"gh issue create failed ({repo_slug}): {_err_msg(proc)}")
    r_proc = _run_gh(gh_bin, plan["restFallback"]["argv"][1:], stdin_text=json.dumps(plan["restFallback"]["stdinJson"]))
    if r_proc.returncode != 0:
        raise RuntimeError(f"REST issue create failed ({repo_slug}): {_err_msg(r_proc)}")
    num, url = _parse_created_issue(r_proc.stdout)
    return {"number": num, "taskId": f"#{num}" if num else "", "url": url, "labels": labels, "via": "rest"}


def _exec_update_plan(gh_bin: str, number: int, cmds: list[dict[str, Any]], rest: dict[str, Any]) -> str:
    for c in cmds:
        proc = _run_gh(gh_bin, c["argv"][1:])
        if proc.returncode == 0:
            continue
        if is_graphql_403(proc.stderr, proc.stdout):
            r_proc = _run_gh(gh_bin, rest["argv"][1:], stdin_text=json.dumps(rest["stdinJson"]))
            if r_proc.returncode != 0:
                raise RuntimeError(f"REST issue update failed (#{number}): {_err_msg(r_proc)}")
            return "rest"
        raise RuntimeError(f"gh {' '.join(c['argv'][1:3])} #{number} failed: {_err_msg(proc)}")
    return "cli"


def close_issue(
    gh_bin: str, repo_slug: str, number: int,
    remove_labels: list[str] | None = None, reason: str = "completed", final_labels: list[str] | None = None,
) -> str:
    """Close an issue and strip status:* labels (REST fallback on GraphQL 403)."""
    return _exec_update_plan(gh_bin, number, *plan_update_issue(
        gh_bin, repo_slug, number, remove_labels=remove_labels, final_labels=final_labels, closing=True, reason=reason,
    ))


def edit_issue(
    gh_bin: str, repo_slug: str, number: int, *,
    title: str | None = None, body: str | None = None,
    add_labels: list[str] | None = None, remove_labels: list[str] | None = None,
    final_labels: list[str] | None = None, reopen: bool = False,
) -> str:
    """Edit/reopen an issue via gh CLI, falling back to REST PATCH on GraphQL 403."""
    return _exec_update_plan(gh_bin, number, *plan_update_issue(
        gh_bin, repo_slug, number, title=title, body=body, add_labels=add_labels,
        remove_labels=remove_labels, final_labels=final_labels, reopen=reopen,
    ))


def find_duplicates(title: str, ref: str, issues: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Find potential duplicates across open + closed issues and build compact cross-lang index."""
    q_norm = _norm_text(title)
    q_tokens = _norm_tokens(f"{title} {ref}")
    q_stages = {m.group(1) for m in STAGE_REF_RE.finditer(f"{title} {ref}")}
    q_files = {m.group(0).lower() for m in FILE_SLUG_RE.finditer(f"{title} {ref}")}
    matches: list[dict[str, Any]] = []
    index_lines: list[str] = []
    for rec in issues:
        r_title, r_ref = rec["title"], rec["ref"]
        index_lines.append(f"{rec['taskId']} | {rec['status']} | {r_title}")
        reasons: list[str] = []
        score = 0.0
        if q_norm and _norm_text(r_title) == q_norm:
            reasons.append("exact")
            score = 1.0
        if (st := q_stages & {m.group(1) for m in STAGE_REF_RE.finditer(f"{r_title} {r_ref}")}):
            reasons.append(f"stage:{','.join(sorted(st))}")
            score = max(score, 0.8)
        if (fl := q_files & {m.group(0).lower() for m in FILE_SLUG_RE.finditer(f"{r_title} {r_ref}")}):
            reasons.append(f"file:{','.join(sorted(fl))}")
            score = max(score, 0.7)
        if q_tokens and (r_tokens := _norm_tokens(f"{r_title} {r_ref}")):
            jac = len(q_tokens & r_tokens) / len(q_tokens | r_tokens)
            if jac >= 0.25:
                reasons.append(f"tokens:{jac:.2f}")
                score = max(score, jac)
        if reasons:
            matches.append({
                "taskId": rec["taskId"], "number": rec["number"], "state": rec["state"],
                "status": rec["status"], "title": r_title, "score": round(score, 2), "reasons": reasons,
            })
    matches.sort(key=lambda m: (-float(m["score"]), int(m["number"])))
    return matches[:8], index_lines


def _compute_updated_labels(
    current: list[str], *, priority: str | None = None, status: str | None = None,
    owner: str | None = None, clear_status: bool = False,
) -> tuple[list[str], list[str], list[str]]:
    remove: list[str] = []
    add: list[str] = []
    kept = list(current)
    groups = [
        (priority, lambda x: x.upper() in PRIORITIES, priority or ""),
        (True if (clear_status or status is not None) else None, lambda x: x.lower() in STATUS_LABELS, "" if clear_status else STATUS_LABEL_MAP.get(status or "", "")),
        (owner, lambda x: x.lower() in OWNER_LABELS, OWNER_LABEL_MAP.get(owner or "", "")),
    ]
    for active, pred, want in groups:
        if active is None:
            continue
        for lbl in list(kept):
            if pred(lbl) and lbl != want:
                remove.append(lbl)
                kept.remove(lbl)
        if want and want not in kept:
            add.append(want)
            kept.append(want)
    return add, remove, kept


def _parse_plan_items(plan_path: Path) -> list[dict[str, str]]:
    if not plan_path.is_file():
        raise RuntimeError(f"Plan file not found: {plan_path}")
    items: list[dict[str, str]] = []
    for line in plan_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if (m := STAGE_HEAD_RE.match(line)):
            sid = m.group(1)
            items.append({"title": m.group(2).strip() or sid, "ref": sid, "notes": f"Imported from {plan_path.name} ({sid})"})
    return items


def _has_input(args: argparse.Namespace) -> bool:
    return bool(args.mock_data)


def cmd_meta(_a: argparse.Namespace, gh_bin: str, repo_slug: str, deploy_mode: str, project_code: str = "") -> int:
    base = [gh_bin, "issue", "list", "-R", repo_slug]
    view_tpl = shlex.join([gh_bin, "issue", "view", "<N>", "-R", repo_slug, "--json", ISSUE_JSON_FIELDS]).replace("'<N>'", "<N>")
    print(json.dumps({
        "repo": repo_slug, "deployMode": deploy_mode, "projectCode": project_code, "ghBin": gh_bin,
        "listOpenCmd": shlex.join([*base, "--state", "open", "--limit", "200", "--json", ISSUE_JSON_FIELDS]),
        "listAllCmd": shlex.join([*base, "--state", "all", "--limit", "200", "--json", ISSUE_JSON_FIELDS]),
        "viewCmdTemplate": view_tpl,
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_init_labels(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str) -> int:
    out = {"mode": "emit-gh", "repo": repo_slug, "commands": plan_init_labels(gh_bin, repo_slug)} if args.emit_gh else init_labels(gh_bin, repo_slug)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_get(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str, project_code: str = "") -> int:
    rec = fetch_issue(gh_bin, repo_slug, parse_task_number(args.task_id), mock_data=args.mock_data)
    rec["projectCode"] = project_code
    print(json.dumps(rec, ensure_ascii=False))
    return 0


def cmd_list(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str, project_code: str = "") -> int:
    want_state = "all" if (args.all or args.status == "Done") else "open"
    if _has_input(args):
        all_issues = fetch_issues(gh_bin, repo_slug, state="all", limit=args.limit_fetch, mock_data=args.mock_data)
        issues = all_issues if want_state == "all" else [i for i in all_issues if i["state"] == "OPEN"]
        hidden_done = sum(1 for i in all_issues if i["state"] == "CLOSED") if want_state == "open" else 0
    else:
        issues, hidden_done = fetch_issues(gh_bin, repo_slug, state=want_state, limit=args.limit_fetch), 0
    shown = [
        f"{r['taskId']} | {r['priority']} | {r['status']} | {r['owner']} | {r['title']}" + (f" [{r['ref']}]" if r["ref"] else "")
        for r in issues
        if (not args.status or r["status"] == args.status) and (not args.priority or r["priority"] == args.priority)
        and (not args.owner or r["owner"] == args.owner) and (args.all or args.status or r["status"] != "Done")
    ]
    if not args.all and not args.status:
        hidden_done += sum(1 for r in issues if r["status"] == "Done" and (not args.priority or r["priority"] == args.priority) and (not args.owner or r["owner"] == args.owner))
    total = len(shown)
    shown = shown[: args.limit] if args.limit > 0 else shown
    print(f"repo={repo_slug}{' code=' + project_code if project_code else ''} shown={len(shown)}/{total} hiddenDone={hidden_done}")
    for line in shown:
        print(line)
    return 0


def cmd_check_dup(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str) -> int:
    matches, index_lines = find_duplicates(args.title, args.ref, fetch_issues(gh_bin, repo_slug, state="all", mock_data=args.mock_data))
    out: dict[str, Any] = {"repo": repo_slug, "title": args.title, "matches": matches, **({"repoIndex": index_lines} if args.out_index else {})}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _validate_add_fields(args: argparse.Namespace) -> tuple[list[str], str]:
    _validate_enum(args.priority, PRIORITIES, "priority")
    _validate_enum(args.status, STATUSES, "status")
    _validate_enum(args.owner, OWNERS, "owner")
    return build_labels(args.priority, args.status, args.owner), format_issue_body(ref=args.ref, due=args.due, notes=args.notes)


def cmd_prepare_add(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str) -> int:
    labels, body = _validate_add_fields(args)
    matches, index_lines = find_duplicates(args.title, args.ref, fetch_issues(gh_bin, repo_slug, state="all", mock_data=args.mock_data))
    cmd = f"python3 -B scripts/sp-tasks.py --repo-slug {repo_slug} add --title {json.dumps(args.title)} --priority {args.priority} --status {json.dumps(args.status)} --owner {args.owner}"
    for flag, val in (("--ref", args.ref), ("--due", args.due), ("--notes", args.notes)):
        if val:
            cmd += f" {flag} {json.dumps(val)}"
    plan = plan_create_issue(gh_bin, repo_slug, args.title, body, labels)
    out: dict[str, Any] = {
        "repo": repo_slug, "title": args.title, "labels": labels, "body": body, "matches": matches,
        "command": cmd, "ghCommand": plan["command"], "restFallback": plan["restFallback"],
        **({"repoIndex": index_lines} if args.out_index else {}),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_add(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str) -> int:
    labels, body = _validate_add_fields(args)
    if args.emit_gh:
        plan = plan_create_issue(gh_bin, repo_slug, args.title, body, labels)
        out: dict[str, Any] = {"mode": "emit-gh", "repo": repo_slug, "title": args.title, "labels": labels, "commands": [plan], "restFallback": plan["restFallback"]}
        if args.status == "Done":
            out["closeNote"] = f"Run {gh_bin} issue close <N> -R {repo_slug} after create returns #<N>."
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    created = create_issue(gh_bin, repo_slug, args.title, body, labels)
    if args.status == "Done" and created.get("number"):
        close_issue(gh_bin, repo_slug, int(created["number"]), final_labels=labels)
        created["state"] = "CLOSED"
    else:
        created["state"] = "OPEN"
    created.update({"repo": repo_slug, "title": args.title})
    print(json.dumps(created, ensure_ascii=False, indent=2))
    return 0


def cmd_update(args: argparse.Namespace, gh_bin: str, repo_slug: str, deploy_mode: str) -> int:
    num = parse_task_number(args.task_id)
    cur = fetch_issue(gh_bin, repo_slug, num, mock_data=args.mock_data)
    want_status = (("Staging" if cur["status"] == "Staging" else "In Progress") if deploy_mode == "manual-staging-prod" else "Done") if args.ship else args.status
    for val, allowed, lbl in ((want_status, STATUSES, "status"), (args.priority, PRIORITIES, "priority"), (args.owner, OWNERS, "owner")):
        if val is not None:
            _validate_enum(val, allowed, lbl)
    new_body = format_issue_body(
        ref=cur["ref"] if args.ref is None else args.ref, due=cur["due"] if args.due is None else args.due,
        legacy_id=cur["legacyId"], notes=cur["notes"] if args.notes is None else args.notes,
    ) if any(v is not None for v in (args.ref, args.due, args.notes)) else None
    closing, reopening = want_status == "Done", (want_status is not None and want_status != "Done" and cur["state"] == "CLOSED")
    add_labels, remove_labels, final_labels = _compute_updated_labels(cur["labels"], priority=args.priority, status=want_status, owner=args.owner, clear_status=closing)
    base = {"repo": repo_slug, "taskId": f"#{num}", "number": num, "deployMode": deploy_mode, "status": want_status or cur["status"], "addLabels": add_labels, "removeLabels": remove_labels, "labels": final_labels}
    if not any((args.title is not None, new_body is not None, add_labels, remove_labels, closing, reopening)):
        if not args.ship:
            raise RuntimeError("No fields specified to update")
        extra = {"mode": "emit-gh", "commands": []} if args.emit_gh else {"via": "none"}
        print(json.dumps({**base, "state": cur["state"], "noOp": True, **extra}, ensure_ascii=False, indent=2))
        return 0
    new_state = "CLOSED" if closing else ("OPEN" if reopening else cur["state"])
    if args.emit_gh:
        cmds, rest = plan_update_issue(gh_bin, repo_slug, num, title=args.title, body=new_body, add_labels=add_labels, remove_labels=remove_labels, final_labels=final_labels, reopen=reopening, closing=closing)
        print(json.dumps({**base, "mode": "emit-gh", "state": new_state, "commands": cmds, "restFallback": rest}, ensure_ascii=False, indent=2))
        return 0
    if closing and any((args.title is not None, new_body is not None, add_labels)):
        via = edit_issue(gh_bin, repo_slug, num, title=args.title, body=new_body, add_labels=add_labels, remove_labels=remove_labels, final_labels=final_labels)
        via = "rest" if close_issue(gh_bin, repo_slug, num, final_labels=final_labels) == "rest" else via
    elif closing:
        via = close_issue(gh_bin, repo_slug, num, remove_labels=remove_labels, final_labels=final_labels)
    else:
        via = edit_issue(gh_bin, repo_slug, num, title=args.title, body=new_body, add_labels=add_labels, remove_labels=remove_labels, final_labels=final_labels, reopen=reopening)
    print(json.dumps({**base, "state": new_state, "via": via}, ensure_ascii=False, indent=2))
    return 0


def cmd_close(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str) -> int:
    num = parse_task_number(args.task_id)
    cur = fetch_issue(gh_bin, repo_slug, num, mock_data=args.mock_data)
    _, remove_labels, final_labels = _compute_updated_labels(cur["labels"], clear_status=True)
    if args.emit_gh:
        cmds, rest = plan_update_issue(gh_bin, repo_slug, num, remove_labels=remove_labels, final_labels=final_labels, closing=True, reason=args.reason)
        print(json.dumps({"mode": "emit-gh", "repo": repo_slug, "taskId": f"#{num}", "number": num, "state": "CLOSED", "reason": args.reason, "removeLabels": remove_labels, "commands": cmds, "restFallback": rest}, ensure_ascii=False, indent=2))
        return 0
    via = close_issue(gh_bin, repo_slug, num, remove_labels=remove_labels, reason=args.reason, final_labels=final_labels)
    print(json.dumps({"repo": repo_slug, "taskId": f"#{num}", "number": num, "state": "CLOSED", "reason": args.reason, "removeLabels": remove_labels, "via": via}, ensure_ascii=False, indent=2))
    return 0


def cmd_import(args: argparse.Namespace, gh_bin: str, repo_slug: str, _d: str) -> int:
    _validate_enum(args.priority, PRIORITIES, "priority")
    _validate_enum(args.owner, OWNERS, "owner")
    if args.items_json:
        raw_items = json.loads(args.items_json.read_text(encoding="utf-8"))
        if not isinstance(raw_items, list):
            raise RuntimeError(f"Expected JSON array in {args.items_json}")
        candidates = [
            {"title": str(it.get("title") or "").strip(), "ref": str(it.get("ref") or "").strip(), "notes": str(it.get("notes") or "").strip(),
             "priority": str(it.get("priority") or args.priority), "owner": str(it.get("owner") or args.owner), "due": str(it.get("due") or "").strip()}
            for it in raw_items if isinstance(it, dict) and str(it.get("title") or "").strip()
        ]
    else:
        plan_path = args.plan or ((args.repo or Path.cwd()) / "docs" / "PLAN.md")
        candidates = [{**it, "priority": args.priority, "owner": args.owner, "due": ""} for it in _parse_plan_items(plan_path)]
    existing = fetch_issues(gh_bin, repo_slug, state="all", mock_data=args.mock_data)
    to_create, skipped_dups = [], []
    for item in candidates:
        matches, _ = find_duplicates(item["title"], item["ref"], existing)
        (skipped_dups if (matches and matches[0]["score"] >= 0.7) else to_create).append({"title": item["title"], "matches": matches[:3]} if (matches and matches[0]["score"] >= 0.7) else {**item, "matches": matches})
    if args.emit_gh and args.apply:
        cmds = [{**plan_create_issue(gh_bin, repo_slug, it["title"], format_issue_body(ref=it["ref"], due=it["due"], notes=it["notes"]), build_labels(it["priority"], "To Do", it["owner"])), "title": it["title"]} for it in to_create]
        print(json.dumps({"mode": "emit-gh", "repo": repo_slug, "commands": cmds, "skippedDuplicates": skipped_dups}, ensure_ascii=False, indent=2))
        return 0
    if not args.apply:
        print(json.dumps({"mode": "dry-run", "repo": repo_slug, "toCreate": to_create, "skippedDuplicates": skipped_dups}, ensure_ascii=False, indent=2))
        return 0
    created = [{**create_issue(gh_bin, repo_slug, it["title"], format_issue_body(ref=it["ref"], due=it["due"], notes=it["notes"]), build_labels(it["priority"], "To Do", it["owner"])), "title": it["title"]} for it in to_create]
    print(json.dumps({"mode": "apply", "repo": repo_slug, "created": created, "skippedDuplicates": skipped_dups}, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Per-repo GitHub Issues tracker helper for spec-pipeline.")
    ap.add_argument("--repo", type=Path, default=None, help="Project repo root to read AGENTS.md and git remote origin")
    ap.add_argument("--repo-slug", "-R", dest="repo_slug", default="", help="Explicit GitHub owner/repo override")
    ap.add_argument("--gh-bin", default="", help="Override path to gh executable (or set SP_GH_BIN)")
    ap.add_argument("--input", "--mock-data", dest="mock_data", default="", help="Read GitHub issues JSON from file or '-' (stdin pipe)")
    ap.add_argument("--emit-gh", action="store_true", help="Emit top-level gh commands instead of running gh as a subprocess")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("meta", help="Print resolved repo/deploy/code and top-level gh read commands")
    sub.add_parser("init-labels", help="Idempotently create standard priority/status/owner labels")
    sub.add_parser("get").add_argument("task_id", help="Issue number (#42 or 42)")
    p_list = sub.add_parser("list")
    for flag in ("--status", "--priority", "--owner"):
        p_list.add_argument(flag, default="")
    p_list.add_argument("--all", action="store_true")
    p_list.add_argument("--limit", type=int, default=40)
    p_list.add_argument("--limit-fetch", type=int, default=200)
    p_dup = sub.add_parser("check-dup")
    p_dup.add_argument("--title", required=True)
    p_dup.add_argument("--ref", default="")
    p_dup.add_argument("--out-index", action="store_true")
    for name in ("prepare-add", "add"):
        p = sub.add_parser(name)
        p.add_argument("--title", required=True)
        for flag, dflt in (("--priority", "P1"), ("--status", "To Do"), ("--owner", "Agent"), ("--ref", ""), ("--due", "")):
            p.add_argument(flag, default=dflt)
        p.add_argument("--notes", "--description", dest="notes", default="")
        if name == "prepare-add":
            p.add_argument("--out-index", action="store_true")
    p_upd = sub.add_parser("update")
    p_upd.add_argument("task_id")
    for flag in ("--title", "--status", "--priority", "--owner", "--ref", "--due"):
        p_upd.add_argument(flag, default=None)
    p_upd.add_argument("--notes", "--description", dest="notes", default=None)
    p_upd.add_argument("--ship", action="store_true")
    p_cls = sub.add_parser("close")
    p_cls.add_argument("task_id")
    p_cls.add_argument("--reason", choices=("completed", "not_planned"), default="completed")
    p_imp = sub.add_parser("import")
    p_imp.add_argument("--plan", type=Path, default=None)
    p_imp.add_argument("--items-json", type=Path, default=None)
    p_imp.add_argument("--priority", default="P1")
    p_imp.add_argument("--owner", default="Agent")
    p_imp.add_argument("--apply", action="store_true")
    return ap


def main() -> int:
    args = build_parser().parse_args()
    try:
        gh_bin = resolve_gh_bin(args.gh_bin)
        repo_slug, deploy_mode, project_code = resolve_repo_and_deploy(args.repo, args.repo_slug, Path(args.mock_data) if (args.mock_data and args.mock_data != "-") else None)
        if args.cmd in ("meta", "get", "list"):
            return {"meta": cmd_meta, "get": cmd_get, "list": cmd_list}[args.cmd](args, gh_bin, repo_slug, deploy_mode, project_code)
        dispatch = {"init-labels": cmd_init_labels, "check-dup": cmd_check_dup, "prepare-add": cmd_prepare_add, "add": cmd_add, "update": cmd_update, "close": cmd_close, "import": cmd_import}
        return dispatch[args.cmd](args, gh_bin, repo_slug, deploy_mode)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
