#!/usr/bin/env python3
"""GitHub CLI & REST fallback execution helpers extracted from sp-tasks.py."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import urllib.parse
from typing import Any

LABEL_SPECS = (
    ("P0", "B60205", "Critical priority"), ("P1", "D93F0B", "High priority"), ("P2", "FBCA04", "Normal priority"),
    ("status:in-progress", "0E8A16", "Task is actively in progress"), ("status:staging", "1D76DB", "Task is deployed to staging"),
    ("status:blocked", "5319E7", "Task is blocked"), ("owner:agent", "0052CC", "Owned by agent"),
    ("owner:manual", "C5DEF5", "Owned by developer/operator"), ("owner:client", "D4C5F9", "Owned by client/stakeholder"),
)
AUTH_ERROR_TOKENS = ("gh auth login", "gh_token", "not logged into any github")
SANDBOX_AUTH_HINT = (
    " (Antigravity injects GH_TOKEN only into top-level plugin gh calls, not python3 child processes. "
    "Pipe top-level gh JSON via '--input -' for reads or pass '--emit-gh' for writes.)"
)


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
