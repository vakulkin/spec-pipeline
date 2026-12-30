#!/usr/bin/env python3
"""Prompt builders and final-sync pre-scan helpers extracted from _sp_waves."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from _sp_common import _keep_repo_path, list_repo_files
from _sp_context import PATH_RE, SKIP_PARTS, build_context_pack
from _sp_repomap import build_repomap
from _sp_symbols import CTAGS_EXCLUDES, load_tags


def run_final_prescan(
    repo_root: Path, plugin_root: Path, changed_files: list[str] | None = None, base_sha: str = ""
) -> str:
    """Deterministic pre-scan digest for the final read-only /sp-sync pass (crosscut scoped to changed files)."""
    prep = str(plugin_root / "scripts" / "sp-audit-prep.py")
    crosscut = [sys.executable, "-B", prep, "crosscut", str(repo_root), "--lens", "all"]
    if changed_files:
        crosscut += ["--files", ",".join(changed_files)]
    diff = (
        ["git", "-C", str(repo_root), "diff", "--stat", base_sha]
        if base_sha
        else ["git", "-C", str(repo_root), "status", "--short"]
    )
    cmds = [
        ("sp-verify", [sys.executable, "-B", str(plugin_root / "scripts" / "sp-verify.py"), str(repo_root), "--strict-budgets"], 900),
        ("crosscut", crosscut, 3200),
        ("git-diff", diff, 1200),
    ]
    sections: list[str] = []
    for label, argv, cap in cmds:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=45, check=False)
            out = (proc.stdout or proc.stderr or "").strip()
            if label == "git-diff" and proc.returncode != 0:
                continue
            sections.append(f"=== {label} (exit={proc.returncode}) ===\n{out[:cap]}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            sections.append(f"=== {label} (error) ===\n{exc}")
    return "\n\n".join(sections)[:6000]


def build_stage_prompt(
    stage: dict[str, Any],
    repo_root: Path,
    plan_rel: str,
    fast_cmds: list[str],
    full_cmds: list[str],
    plugin_root: Path | None = None,
) -> str:
    from _sp_waves import REPOMAP_MIN_FILES, count_stage_files

    fast_note = "; ".join(fast_cmds) if fast_cmds else "targeted unit tests for modified files"
    full_note = "; ".join(full_cmds) if full_cmds else "external gate"
    repo_files = list_repo_files(repo_root, skip_dirs=SKIP_PARTS)
    tag_files = [f for f in repo_files if _keep_repo_path(f, set(CTAGS_EXCLUDES))]
    tags = load_tags(repo_root, files=tag_files)
    pack = build_context_pack(repo_root, stage["body"], tags=tags, repo_files=repo_files)
    pack_lines = "\n".join(ln for ln in pack.splitlines() if not ln.startswith("## Context Pack"))
    needs_map = (
        not pack
        or "0 hits" in pack_lines
        or "unconfirmed" in pack_lines
        or len(count_stage_files(stage["body"])) >= REPOMAP_MIN_FILES
    )
    repomap = ""
    if needs_map:
        focus = list(dict.fromkeys(m.group(1) for m in PATH_RE.finditer(stage["body"] + "\n" + pack)))
        repomap = build_repomap(repo_root, focus, budget=1500, tags=tags, repo_files=repo_files)
    pack_block = "".join(f"\n\n{b}" for b in (pack, repomap) if b)
    return (
        f"Execute ONLY `{stage['id']}` in `{repo_root}`.\n"
        f"Fast tests + 1x fast static/lint/dead-code pre-check before finish: {fast_note}. Forbidden here (runner runs them after `finish`): full `Gate-Full` ({full_note}), `sp-verify.py`, E2E.\n"
        f"In `finish`, fill `briefing` (`what`, `why`, `approach`, `nuances`) in plain language for the user walkthrough.\n\n"
        f"## Stage Spec ({stage['rawHeading']})\n{stage['body']}{pack_block}"
    )


def build_continue_prompt(
    stage: dict[str, Any],
    repo_root: Path,
    plan_rel: str,
    remaining: str,
    fast_cmds: list[str],
    plugin_root: Path | None = None,
) -> str:
    fast_note = "; ".join(fast_cmds) if fast_cmds else "targeted unit tests for modified files"
    pack = build_context_pack(repo_root, remaining + "\n" + stage["body"], budget=2000)
    pack_block = f"\n\n{pack}" if pack else ""
    return (
        f"Continue `{stage['id']}` in `{repo_root}` (`Gate: OPEN`, <=15 model turns). A previous worker ran out of budget; its edits are on disk.\n"
        f"First run `git status --short` and `git diff --stat`, then finish ONLY the remaining work. Do not redo finished edits.\n"
        f"Remaining: {remaining[:1500]}\n"
        f"Gate: run ONLY targeted fast tests ({fast_note}); never full Gate-Full or `sp-verify.py`. Do NOT edit `{plan_rel}`; return `needs_user` on a true BLOCKER.\n"
        f"In `finish`, fill `briefing` (`what`, `why`, `approach`, `nuances`) in plain language for the user walkthrough.\n\n"
        f"## Stage Spec ({stage['rawHeading']})\n{stage['body']}{pack_block}"
    )


def build_retry_prompt(
    stage: dict[str, Any],
    repo_root: Path,
    plan_rel: str,
    failed_cmd: str | None,
    error_tail: str,
    plugin_root: Path | None = None,
) -> str:
    return (
        f"Fix deterministic verification failure after `{stage['id']}` in `{repo_root}` (<=10 turns, batch reads/edits).\n"
        f"Failed check: `{failed_cmd or 'gate'}`. Do NOT edit `{plan_rel}`.\n"
        f"Error tail:\n```\n{error_tail}\n```\n"
        f"Fix the root cause cleanly, verify with the targeted failing command/test only, and report via `finish`."
    )


def build_final_sync_prompt(
    repo_root: Path,
    plugin_root: Path,
    prescan: str,
    changed_files: list[str] | None = None,
    base_sha: str = "",
) -> str:
    from _sp_waves import collect_changed_files

    scoped = collect_changed_files(repo_root, changed_files, base_sha=base_sha)
    scoped_block = (
        "\n".join(f"- `{p}`" for p in scoped)
        if scoped
        else "(no tracked changed files detected; audit only files flagged in pre-scan)"
    )
    return (
        f"Run a strict read-only scoped `/sp-sync all` audit in `{repo_root}` after automated wave execution (<=10 turns, <=20 `read_file` calls total, 0 re-reads).\n"
        f"Read `~/.gemini/config/plugins/spec-pipeline/references/verticals.md` (`{plugin_root}/references/verticals.md` resolved without shell) "
        f"and inspect ONLY the listed changed files plus directly affected contracts/spec sections via batched parallel 300-600L `read_file` calls.\n"
        f"NEVER scan the entire repository, read whole reference docs, read unrelated mocks/fixtures, or touch dependency/build directories or lockfiles.\n\n"
        f"Changed files ({len(scoped)}):\n{scoped_block}\n\n"
        f"Pre-scan results:\n{prescan}\n\n"
        f"Return <=4 KB via `finish`: dense table of any confirmed P0/P1/P2 drifts with verbatim `file:line`, `Observed Risks`, "
        f"or clean `Checked: N files, 0 drifts` + note that repo is ready for `/sp-ship` (including final E2E, if applicable)."
    )
