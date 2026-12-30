#!/usr/bin/env python3
"""Portfolio reporting and Markdown formatters for sp-update.py (stdlib only)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from _sp_common import (  # noqa: E402
    CHECK_RE,
    STAGE_HEADING_RE,
    TRACKER_DEPLOY_RE,
    parse_project_code,
    safe_read_text,
    strip_fenced_blocks,
)


def _fmt_k(val: float) -> str:
    if val >= 1_000_000:
        return f"{val / 1_000_000:.2f}M"
    if val >= 1_000:
        return f"{val / 1_000:.1f}K"
    return f"{int(round(val))}"


def _fmt_delta(val: float | int | None, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    if isinstance(val, int):
        return f"{val:+d}{suffix}"
    return f"{val:+.1f}{suffix}"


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


def _print_release_summary(rel_rep: dict[str, Any]) -> None:
    if rel_rep.get("latestAppVersion"):
        print(f"- Latest hub release: `{rel_rep['latestAppVersion']}`")
    by_prod = rel_rep.get("latestByProduct")
    if isinstance(by_prod, dict) and by_prod:
        print(f"- Latest: {', '.join(f'{prod}={ver}' for prod, ver in by_prod.items())}")
        return
    releases = rel_rep.get("releases")
    if not releases:
        return
    if isinstance(releases, dict):
        latest = releases.get("latest")
        entries: list[str] = []
        if isinstance(latest, dict):
            for prod, info in latest.items():
                if isinstance(info, dict) and info.get("version"):
                    ver = str(info["version"])
                    dt = str(info.get("date") or "").strip()
                    entries.append(f"{prod}={ver} ({dt})" if dt else f"{prod}={ver}")
                elif isinstance(info, str) and info.strip():
                    entries.append(f"{prod}={info.strip()}")
        if entries:
            print(f"- Latest: {', '.join(entries)}")
        else:
            keys = sorted(releases.keys())[:8]
            print(f"- Payload keys: {', '.join(keys)}")
    elif isinstance(releases, list):
        print(f"- Payload items: {len(releases)}")


def _print_markdown(
    mode: str,
    tokens_rep: dict[str, Any] | None,
    rel_rep: dict[str, Any] | None,
    state_saved_to: str = "",
    eval_rep: dict[str, Any] | None = None,
    model_check_rep: dict[str, Any] | None = None,
    pruned_rep: dict[str, Any] | None = None,
    portfolio_rep: dict[str, Any] | None = None,
) -> None:
    del mode
    emitted = False
    if tokens_rep is not None:
        print(f"## Token & Efficiency Report (n={tokens_rep['sessionCount']})")
        if tokens_rep.get("brainWarning"):
            print(f"> Warning: {tokens_rep['brainWarning']}")
        print("| Role | Sessions | Avg Turns | Total Uncached | Avg Uncached | msC% | Cold% | Avg Max Ctx | Dup | CmpDup | Compacts |")
        print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for role in ("main", "worker", "sub"):
            s = tokens_rep["byRole"][role]
            print(
                f"| {role} | {s['sessions']} | {s['avgTurns']:.1f} | {_fmt_k(s['uncached'])} "
                f"| {_fmt_k(s['avgUncached'])} | {s['msCPct']:.1f}% | {s['coldPct']:.1f}% "
                f"| {_fmt_k(s['avgMaxCtx'])} | {s['dup']} | {s['cmpDup']} | {s['compacts']} |"
            )
        if tokens_rep["topBurners"]:
            print("\n### Top Token-Burning Sessions")
            print("| Session | Command | Role | Turns | Uncached In | msC% | Max Ctx | Prompts | Max1P | Sw | CtxN | Dup | CmpDup | Compacts |")
            print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
            for r in tokens_rep["topBurners"]:
                print(
                    f"| {r['label']} | `{r['command']}` | {r['role']} | {r['turns']} "
                    f"| {_fmt_k(r['uncachedIn'])} | {r['msCPct']:.1f}% | {_fmt_k(r['maxCtx'])} "
                    f"| {r['prompts']} | {r['maxTurns1P']} | {r['switches']} | {r['ctxNotices']} "
                    f"| {r['dup']} | {r['cmpDup']} | {r['compacts']} |"
                )
        if tokens_rep["commands"]:
            cmd_line = ", ".join(f"`{k}`={v}" for k, v in tokens_rep["commands"].items())
            print(f"\n### Command Usage\n{cmd_line}")
        if tokens_rep.get("unusedSkills"):
            print(f"Unused skills (in sample): {', '.join(f'`{s}`' for s in tokens_rep['unusedSkills'])}")
        sc = tokens_rep["selfCheck"]
        print(
            f"\n### Plugin Self-Check\n- {sc['verifyLine']}\n"
            f"- Scripts: {sc['scriptCount']} (max: `{sc['maxScriptFile']}` {sc['maxScriptLoc']} LOC)\n"
            f"- rules/AGENTS.md: {sc['rulesBytes']} B"
        )
        if sc["tests"] is not None:
            status = "PASS" if sc["tests"]["ok"] else "FAIL"
            print(f"- Unit tests: {status} ({sc['tests']['summary']})")
        ha = tokens_rep.get("harnessAudit")
        if isinstance(ha, dict):
            print(f"\n### Harness Audit ({ha['passCount']} PASS, {ha['warnCount']} WARN, {ha['failCount']} FAIL)")
            for chk in ha.get("checks") or []:
                print(f"- [{chk['status']}] `{chk['id']}`: {chk['detail']}")
        emitted = True

    if rel_rep is not None:
        if emitted:
            print()
        lu = rel_rep["lastUpdate"]
        print("## Antigravity & AI-Dev Radar")
        print(f"- Last checked: `{rel_rep.get('sinceDate') or lu.get('lastCheckedDate', 'unknown')}` (plugin v`{lu.get('pluginVersion', '?')}`, app v`{lu.get('lastAntigravityAppVersion', '') or '?'}`)")
        if rel_rep.get("statePath"):
            print(f"- State file: `{rel_rep['statePath']}`")
        print(f"- Releases JSON: {rel_rep['sources']['releasesJson']}")
        print(f"- Changelog MD: {rel_rep['sources']['changelogMd']}")
        print(f"- Fetch status: {rel_rep['fetchStatus']} ({rel_rep.get('okCount', 0)}/{rel_rep.get('feedSourcesCount', 0)} feeds ok, {rel_rep.get('totalNewItems', 0)} new items)")
        _print_release_summary(rel_rep)
        quiet: list[str] = []
        for fr in rel_rep.get("feedResults") or []:
            if fr["status"] == "error":
                print(f"\n#### {fr['name']} [ERROR]\n- {fr['error']}")
            elif fr["items"]:
                print(f"\n#### {fr['name']} ({len(fr['items'])} new)")
                for it in fr["items"]:
                    dt = f"[{it['date']}] " if it.get("date") else ""
                    summ = f" - {it['summary']}" if it.get("summary") else ""
                    print(f"- {dt}[{it['title']}]({it['url']}){summ}")
            else:
                quiet.append(fr["id"])
        if quiet:
            print(f"\n- Quiet feeds (0 new): {', '.join(f'`{q}`' for q in quiet)}")
        search_srcs = rel_rep.get("searchSources") or []
        if search_srcs:
            print("\n### Search-Only Sources")
            for ss in search_srcs:
                print(f"- `{ss['id']}` ({ss['name']}): {ss['url']} | query: `{ss['searchQuery']}`")
        if state_saved_to:
            print(f"\n- State saved: `{state_saved_to}`")
        emitted = True

    if eval_rep is not None:
        if emitted:
            print()
        snap = eval_rep["snapshot"]
        prev = eval_rep.get("previous")
        deltas = eval_rep.get("deltas") or {}
        print("## Eval Telemetry Snapshot")
        if eval_rep.get("brainWarning"):
            print(f"> Warning: {eval_rep['brainWarning']}")
        print(
            f"- Timestamp: `{snap['timestamp']}` (plugin v`{snap['pluginVersion']}`, "
            f"sessions={snap['sessions']}, entries={eval_rep['entryCount']})"
        )
        print(f"- History file: `{eval_rep['historyPath']}`")
        print("| Metric | Current | Previous | Delta |")
        print("| :--- | ---: | ---: | ---: |")
        metrics = (
            ("tokens/task", "tokensPerTask", ""),
            ("Cold%", "coldPct", "%"),
            ("msC%", "msCPct", "%"),
            ("avgTurns", "avgTurns", ""),
            ("retries", "retries", ""),
        )
        for label, key, suffix in metrics:
            cur_val = snap[key]
            prev_val = prev.get(key) if isinstance(prev, dict) else None
            prev_str = f"{prev_val}{suffix}" if isinstance(prev_val, (int, float)) else "n/a"
            print(f"| {label} | {cur_val}{suffix} | {prev_str} | {_fmt_delta(deltas.get(key), suffix)} |")
        emitted = True

    if model_check_rep is not None:
        if emitted:
            print()
        print(format_model_check_markdown(model_check_rep))
        emitted = True

    if pruned_rep is not None and int(pruned_rep.get("deletedCount") or 0) > 0:
        if emitted:
            print()
        print(f"- Pruned {pruned_rep['deletedCount']} stale guard-state file(s) (>{pruned_rep.get('maxAgeDays', 30)}d) from `{pruned_rep.get('dataDir', '')}`")
        emitted = True

    if portfolio_rep is not None:
        if emitted:
            print()
        print(format_portfolio_markdown(portfolio_rep))
