#!/usr/bin/env python3
"""One-time idempotent migrator from Google Sheets tracker to per-repo GitHub Issues."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = Path.home() / ".gemini" / "antigravity" / "sp-data" / "tracker.json"
LEGACY_ID_RE = re.compile(r"(?im)^\s*Legacy-ID:\s*([A-Za-z0-9_-]+)\s*$")


def _load_sp_tasks() -> Any:
    path = SCRIPT_DIR / "sp-tasks.py"
    spec = importlib.util.spec_from_file_location("sp_tasks_shared", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load shared module: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _col_letter(idx: int) -> str:
    out = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out = chr(65 + rem) + out
    return out


def _load_sheets_config(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise RuntimeError(f"Tracker config not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("spreadsheetId"):
        raise RuntimeError(f"Invalid tracker config: {path}")
    return data


def _read_tasks_rows(cfg: dict[str, Any], mock_sheets: Path | None) -> list[list[str]]:
    sheets = cfg.get("sheets") or {}
    t_name = str(sheets.get("tasks") or "Tasks")
    if mock_sheets is not None:
        mock = json.loads(mock_sheets.read_text(encoding="utf-8"))
        rows = mock.get(t_name, []) if isinstance(mock, dict) else mock
        return [[str(c) for c in r] for r in rows if isinstance(r, list)]

    sid = str(cfg["spreadsheetId"])
    ncols = len(cfg.get("columns") or []) or 10
    end_col = _col_letter(ncols - 1)
    a1_range = f"{t_name}!A1:{end_col}"
    try:
        proc = subprocess.run(
            ["gsheets", "readonly", "read", sid, a1_range, "--json"],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"gsheets CLI not found; run top-level 'gsheets readonly read {sid} {a1_range!r} --json' and pass --sheets-json."
        ) from exc
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        hint = ""
        low = err.lower()
        if any(tok in low for tok in ("needs authentication", "auth login", "security policy", "unauthorized", "401")):
            hint = (
                " (Antigravity injects Google OAuth only into top-level gsheets calls, not python3 child processes. "
                f"Run top-level `gsheets readonly read {sid} '{a1_range}' --json` to a file and pass --sheets-json.)"
            )
        raise RuntimeError(f"gsheets readonly read failed ({a1_range}): {err}{hint}")
    raw = proc.stdout.strip()
    if not raw:
        return []
    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        parsed = parsed.get("values") or []
    if not isinstance(parsed, list):
        return []
    return [[str(c) for c in row] for row in parsed if isinstance(row, list)]


def _parse_sheet_tasks(rows: list[list[str]], cfg: dict[str, Any]) -> list[dict[str, str]]:
    if not rows:
        return []
    default_cols = list(cfg.get("columns") or [
        "Task ID", "Project", "Task", "Priority", "Status", "Owner", "Ref", "Notes", "Due Date", "Updated",
    ])
    header = [str(c).strip() for c in rows[0]] if rows else default_cols
    col_idx = {name: i for i, name in enumerate(header)}
    notes_key = "Notes" if "Notes" in col_idx else ("Description" if "Description" in col_idx else "")

    def cell(row: list[str], key: str) -> str:
        idx = col_idx.get(key)
        if idx is None or idx >= len(row):
            return ""
        return row[idx].strip()

    tasks: list[dict[str, str]] = []
    for row in rows[1:]:
        tid = cell(row, "Task ID")
        title = cell(row, "Task")
        if not tid or not title:
            continue
        tasks.append({
            "taskId": tid,
            "project": cell(row, "Project"),
            "title": title,
            "priority": cell(row, "Priority") or "P1",
            "status": cell(row, "Status") or "To Do",
            "owner": cell(row, "Owner") or "Agent",
            "ref": cell(row, "Ref"),
            "notes": cell(row, notes_key) if notes_key else "",
            "due": cell(row, "Due Date"),
        })
    return tasks


def _collect_existing_legacy_ids(issues: list[dict[str, Any]]) -> dict[str, str]:
    found: dict[str, str] = {}
    for rec in issues:
        body = str(rec.get("body") or "")
        m = LEGACY_ID_RE.search(body)
        if m:
            found[m.group(1).upper()] = str(rec.get("taskId") or f"#{rec.get('number', '')}")
    return found


def migrate(args: argparse.Namespace) -> dict[str, Any]:
    sp_tasks = _load_sp_tasks()
    cfg = _load_sheets_config(args.config) if (args.mock_sheets is None or args.config.is_file()) else {
        "spreadsheetId": "MOCK",
        "sheets": {"tasks": "Tasks"},
    }
    rows = _read_tasks_rows(cfg, args.mock_sheets)
    all_tasks = _parse_sheet_tasks(rows, cfg)
    project_code = args.project.strip().upper()
    gh_bin = sp_tasks.resolve_gh_bin(args.gh_bin)
    existing_issues = sp_tasks.fetch_issues(gh_bin, args.repo, state="all", limit=500, mock_data=args.mock_github)
    existing_legacy = _collect_existing_legacy_ids(existing_issues)

    to_create: list[dict[str, Any]] = []
    skipped_existing: list[dict[str, str]] = []
    skipped_done: list[str] = []

    for task in all_tasks:
        if task["project"].upper() != project_code:
            continue
        if task["status"] == "Done" and not args.include_done:
            skipped_done.append(task["taskId"])
            continue
        legacy_key = task["taskId"].upper()
        if legacy_key in existing_legacy:
            skipped_existing.append({"legacyId": task["taskId"], "issue": existing_legacy[legacy_key]})
            continue

        priority = task["priority"] if task["priority"] in sp_tasks.PRIORITIES else "P1"
        owner = task["owner"] if task["owner"] in sp_tasks.OWNERS else "Agent"
        status = task["status"] if task["status"] in sp_tasks.STATUSES else "To Do"
        labels = sp_tasks.build_labels(priority, status, owner)
        body = sp_tasks.format_issue_body(
            ref=task["ref"],
            due=task["due"],
            legacy_id=task["taskId"],
            notes=task["notes"],
        )
        to_create.append({
            "legacyId": task["taskId"],
            "title": task["title"],
            "status": status,
            "priority": priority,
            "owner": owner,
            "labels": labels,
            "body": body,
        })

    if args.emit_gh:
        issue_cmds: list[dict[str, Any]] = []
        for item in to_create:
            plan = sp_tasks.plan_create_issue(gh_bin, args.repo, item["title"], item["body"], item["labels"])
            entry: dict[str, Any] = {
                "legacyId": item["legacyId"], "title": item["title"], "labels": item["labels"],
                "closed": item["status"] == "Done", **plan,
            }
            if item["status"] == "Done":
                entry["closeNote"] = "Run gh issue close <N> -R " + args.repo + " after create returns #<N>."
            issue_cmds.append(entry)
        return {
            "mode": "emit-gh",
            "project": project_code,
            "repo": args.repo,
            "includeDone": bool(args.include_done),
            "toCreate": to_create,
            "skippedExisting": skipped_existing,
            "skippedDone": skipped_done,
            "initLabelCommands": sp_tasks.plan_init_labels(gh_bin, args.repo),
            "issueCommands": issue_cmds,
        }

    if not args.apply:
        return {
            "mode": "dry-run",
            "project": project_code,
            "repo": args.repo,
            "includeDone": bool(args.include_done),
            "toCreate": to_create,
            "skippedExisting": skipped_existing,
            "skippedDone": skipped_done,
        }

    sp_tasks.init_labels(gh_bin, args.repo)
    created: list[dict[str, Any]] = []
    for item in to_create:
        res = sp_tasks.create_issue(gh_bin, args.repo, item["title"], item["body"], item["labels"])
        closed = False
        if item["status"] == "Done" and res.get("number"):
            sp_tasks.close_issue(gh_bin, args.repo, int(res["number"]), final_labels=item["labels"])
            closed = True
        created.append({
            "legacyId": item["legacyId"],
            "taskId": res.get("taskId", ""),
            "number": res.get("number", 0),
            "url": res.get("url", ""),
            "labels": item["labels"],
            "closed": closed,
            "via": res.get("via", "cli"),
        })

    return {
        "mode": "apply",
        "project": project_code,
        "repo": args.repo,
        "includeDone": bool(args.include_done),
        "labelsInitialized": True,
        "created": created,
        "skippedExisting": skipped_existing,
        "skippedDone": skipped_done,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Migrate Google Sheets tracker rows into per-repo GitHub Issues.")
    ap.add_argument("--project", required=True, help="Project code from Google Sheets Tasks.Project")
    ap.add_argument("--repo", required=True, help="Target GitHub repository (owner/repo)")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Path to legacy tracker.json")
    ap.add_argument("--include-done", action="store_true", help="Also migrate Done tasks (created and immediately closed)")
    mode = ap.add_mutually_exclusive_group()
    ap.add_argument("--dry-run", action="store_true", help="Preview migration without writing to GitHub (default)")
    mode.add_argument("--apply", action="store_true", help="Create labels and issues in GitHub")
    mode.add_argument("--emit-gh", action="store_true", help="Emit top-level gh commands instead of running gh subprocesses")
    ap.add_argument("--gh-bin", default="", help="Override path to gh executable")
    ap.add_argument("--sheets-json", "--mock-sheets", dest="mock_sheets", type=Path, default=None, help="JSON fixture or top-level gsheets output for Tasks")
    ap.add_argument("--github-json", "--mock-github", dest="mock_github", type=Path, default=None, help="JSON fixture or top-level gh output for existing GitHub Issues")
    return ap


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()
    try:
        report = migrate(args)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
