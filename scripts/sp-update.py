#!/usr/bin/env python3
"""Read-only Spec Pipeline telemetry analyzer, harness auditor, and AI-dev radar."""

from __future__ import annotations

import argparse
import contextlib
import glob
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX fallback)
    fcntl = None  # type: ignore[assignment]

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import atomic_write_text  # noqa: E402
from _sp_harness_audit import (  # noqa: E402
    check_live_models,
    collect_portfolio_report,
    format_model_check_markdown,
    format_portfolio_markdown,
    prune_stale_guard_states,
    run_harness_audit,
)
from _sp_radar import (  # noqa: E402
    REAL_PLUGIN_ROOT,
    fetch_radar,
    load_update_state,
    resolve_data_dir,
    resolve_plugin_version,
    save_update_state,
)

DEFAULT_PLUGIN_ROOT = SCRIPT_DIR.parent
DEFAULT_BRAIN = Path.home() / ".gemini" / "antigravity" / "brain"
RELEASES_URL = "https://antigravity.google/api/releases.json"
CHANGELOG_URL = "https://antigravity.google/docs/changelog.md"
SP_LEAD_CMD_RE = re.compile(r"^\s*(/sp-[a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?:\s|$)", re.IGNORECASE)
SP_SKILL_TAG_RE = re.compile(r'use the "(sp-[a-z][a-z0-9]*(?:-[a-z0-9]+)*)" skill', re.IGNORECASE)
SUBAGENT_MARKERS = ("You are a subagent", "<SUBAGENT", "Single-wave execution agent")


def _fmt_k(val: float) -> str:
    if val >= 1_000_000:
        return f"{val / 1_000_000:.2f}M"
    if val >= 1_000:
        return f"{val / 1_000:.1f}K"
    return f"{int(round(val))}"


def _load_compare_module(plugin_root: Path) -> Any:
    cmp_path = plugin_root / "benchmarks" / "compare_sessions.py"
    spec = importlib.util.spec_from_file_location("sp_compare_sessions", cmp_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {cmp_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _count_commands(tp: Path) -> Counter[str]:
    counts: Counter[str] = Counter()
    first_user_seen = False
    try:
        with tp.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if '"USER_INPUT"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("type") != "USER_INPUT":
                    continue
                raw = str(ev.get("content") or "")
                if not first_user_seen:
                    first_user_seen = True
                    if any(marker in raw for marker in SUBAGENT_MARKERS):
                        return Counter()
                m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", raw, re.DOTALL)
                txt = (m.group(1) if m else raw).strip()
                lm = SP_LEAD_CMD_RE.match(txt)
                if lm:
                    counts[lm.group(1).lower()] += 1
                    continue
                sm = SP_SKILL_TAG_RE.search(raw)
                if sm:
                    counts["/" + sm.group(1).lower()] += 1
    except OSError:
        pass
    return counts


def _inspect_session_pattern(tp: Path) -> dict[str, int]:
    prompts = switches = ctx_notices = cur_turns = max_turns_1p = 0
    prev_model: str | None = None
    try:
        with tp.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if '"USER_INPUT"' not in line and '"PLANNER_RESPONSE"' not in line and '"SYSTEM_MESSAGE"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                et = ev.get("type")
                if et == "USER_INPUT":
                    if prompts > 0 and cur_turns > max_turns_1p:
                        max_turns_1p = cur_turns
                    prompts += 1
                    cur_turns = 0
                elif et == "PLANNER_RESPONSE":
                    cur_turns += 1
                    m = str(ev.get("model") or "")
                    if prev_model and m and m != prev_model:
                        switches += 1
                    if m:
                        prev_model = m
                elif et == "SYSTEM_MESSAGE" and "Context" in str(ev.get("content") or ""):
                    ctx_notices += 1
        if cur_turns > max_turns_1p:
            max_turns_1p = cur_turns
    except OSError:
        pass
    return {
        "prompts": prompts,
        "maxTurns1P": max_turns_1p,
        "switches": switches,
        "ctxNotices": ctx_notices,
    }


def _summarize_role(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    if n == 0:
        return {"sessions": 0, "avgTurns": 0.0, "uncached": 0, "avgUncached": 0.0, "msCPct": 0.0, "coldPct": 0.0, "avgMaxCtx": 0.0, "dup": 0, "cmpDup": 0, "compacts": 0}
    unc = sum(int(r.get("uncached_in") or 0) for r in rows)
    msc = sum(int(r.get("model_switch_uncached") or 0) for r in rows)
    cold = sum(int(r.get("cold_in") or 0) for r in rows)
    return {
        "sessions": n,
        "avgTurns": round(sum(int(r.get("turns") or 0) for r in rows) / n, 1),
        "uncached": unc,
        "avgUncached": round(unc / n, 1),
        "msCPct": round((msc / unc * 100.0) if unc else 0.0, 1),
        "coldPct": round((cold / unc * 100.0) if unc else 0.0, 1),
        "avgMaxCtx": round(sum(int(r.get("max_ctx") or 0) for r in rows) / n, 1),
        "dup": sum(int(r.get("duplicate_reads") or 0) for r in rows),
        "cmpDup": sum(int(r.get("post_compact_reads") or 0) for r in rows),
        "compacts": sum(int(r.get("compacts") or 0) for r in rows),
    }


def run_self_check(plugin_root: Path, with_tests: bool) -> dict[str, Any]:
    scripts_dir = plugin_root / "scripts"
    py_files = sorted(scripts_dir.glob("*.py")) if scripts_dir.is_dir() else []
    max_loc = 0
    max_loc_file = ""
    for pf in py_files:
        try:
            loc = len(pf.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
        if loc > max_loc:
            max_loc = loc
            max_loc_file = pf.name
    rules_path = plugin_root / "rules" / "AGENTS.md"
    rules_bytes = rules_path.stat().st_size if rules_path.is_file() else 0

    verify_py = scripts_dir / "sp-verify.py"
    verify_ok = False
    verify_line = "missing sp-verify.py"
    if verify_py.is_file():
        try:
            proc = subprocess.run(
                [sys.executable, "-B", str(verify_py), str(plugin_root), "--strict-budgets", "--full-scan"],
                capture_output=True, text=True, timeout=30, check=False,
            )
            verify_ok = proc.returncode == 0
            first_lines = (proc.stdout or proc.stderr).strip().splitlines()
            verify_line = first_lines[0] if first_lines else f"exit {proc.returncode}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            verify_line = f"error: {exc}"

    tests_info: dict[str, Any] | None = None
    if with_tests and (plugin_root / "tests").is_dir():
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(plugin_root / "tests"), "-p", "test_*.py"],
                capture_output=True, text=True, timeout=90, check=False,
            )
            tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip().splitlines()
            summary = tail[-1] if tail else f"exit {proc.returncode}"
            tests_info = {"ok": proc.returncode == 0, "summary": summary}
        except (OSError, subprocess.TimeoutExpired) as exc:
            tests_info = {"ok": False, "summary": f"error: {exc}"}

    return {
        "verifyOk": verify_ok,
        "verifyLine": verify_line,
        "scriptCount": len(py_files),
        "maxScriptLoc": max_loc,
        "maxScriptFile": max_loc_file,
        "rulesBytes": rules_bytes,
        "tests": tests_info,
    }


def _collect_session_rows(
    plugin_root: Path, brain_dir: Path, latest: int, repo: str
) -> tuple[list[dict[str, Any]], dict[str, Path], Counter[str], int, str]:
    cmp_mod = _load_compare_module(plugin_root)
    rows: list[dict[str, Any]] = []
    tp_by_id: dict[str, Path] = {}
    cmd_counts: Counter[str] = Counter()
    scanned_transcripts = 0
    brain_warning = ""

    if latest > 0:
        try:
            if not brain_dir.is_dir():
                brain_warning = f"brain_dir not found: {brain_dir}"
            else:
                os.listdir(brain_dir)
                cands = glob.glob(str(brain_dir / "*" / ".system_generated" / "logs" / "transcript.jsonl"))
                scanned_transcripts = len(cands)
                if scanned_transcripts == 0:
                    brain_warning = (
                        "0 transcripts visible under brain_dir "
                        "(sandbox may hide ~/.gemini/antigravity/brain/*; re-run outside sandbox or check --brain-dir)"
                    )
                cands_mt: list[tuple[float, str]] = []
                for p_str in cands:
                    try:
                        cands_mt.append((os.path.getmtime(p_str), p_str))
                    except OSError:
                        continue
                cands_mt.sort(reverse=True)
                scan_cap = max(latest * 5, 60)
                for _, raw_p in cands_mt[:scan_cap]:
                    tp = Path(raw_p)
                    row = cmp_mod.parse_transcript(tp)
                    if int(row.get("turns") or 0) == 0:
                        continue
                    if repo and not cmp_mod._matches_repo(row.get("workspace_hint", ""), repo):
                        continue
                    rows.append(row)
                    tp_by_id[str(row.get("id") or "")] = tp
                    cmd_counts.update(_count_commands(tp))
                    if len(rows) >= latest:
                        break
        except PermissionError:
            brain_warning = f"brain_dir unreadable in sandbox ({brain_dir}) - re-run outside sandbox or pass --brain-dir"
        except OSError as exc:
            brain_warning = f"brain_dir unreadable ({brain_dir}: {exc})"

    return rows, tp_by_id, cmd_counts, scanned_transcripts, brain_warning


def collect_tokens_report(plugin_root: Path, brain_dir: Path, latest: int, repo: str, with_tests: bool) -> dict[str, Any]:
    rows, tp_by_id, cmd_counts, scanned_transcripts, brain_warning = _collect_session_rows(
        plugin_root, brain_dir, latest, repo
    )

    by_role: dict[str, dict[str, Any]] = {}
    for role in ("main", "worker", "sub"):
        by_role[role] = _summarize_role([r for r in rows if r.get("role") == role])

    top_burners = sorted(rows, key=lambda r: int(r.get("uncached_in") or 0), reverse=True)[:5]
    top_out: list[dict[str, Any]] = []
    for r in top_burners:
        tp = tp_by_id.get(str(r.get("id") or ""))
        pat = _inspect_session_pattern(tp) if tp is not None else {"prompts": 0, "maxTurns1P": 0, "switches": 0, "ctxNotices": 0}
        top_out.append({
            "label": r.get("label"),
            "command": r.get("command"),
            "role": r.get("role"),
            "turns": r.get("turns"),
            "uncachedIn": r.get("uncached_in"),
            "maxCtx": r.get("max_ctx"),
            "msCPct": round((int(r.get("model_switch_uncached") or 0) / max(1, int(r.get("uncached_in") or 0))) * 100.0, 1),
            "dup": r.get("duplicate_reads", 0),
            "cmpDup": r.get("post_compact_reads", 0),
            "compacts": r.get("compacts", 0),
            **pat,
        })

    unused_skills: list[str] = []
    skills_dir = plugin_root / "skills"
    if rows and skills_dir.is_dir():
        for sf in sorted(skills_dir.glob("*/SKILL.md")):
            cmd_name = "/" + sf.parent.name.lower()
            if cmd_counts.get(cmd_name, 0) == 0:
                unused_skills.append(cmd_name)

    return {
        "sessionCount": len(rows),
        "scannedTranscripts": scanned_transcripts,
        "brainWarning": brain_warning,
        "byRole": by_role,
        "topBurners": top_out,
        "commands": dict(cmd_counts.most_common(12)),
        "unusedSkills": unused_skills,
        "selfCheck": run_self_check(plugin_root, with_tests=with_tests),
        "harnessAudit": run_harness_audit(plugin_root),
    }


def collect_releases_report(
    plugin_root: Path,
    do_fetch: bool,
    since_override: str = "",
    data_dir: Path | None = None,
) -> dict[str, Any]:
    state, state_path = load_update_state(plugin_root, data_dir=data_dir)
    effective_since = since_override.strip() or str(state.get("lastCheckedDate") or "")
    seen_urls = {str(u).strip() for u in (state.get("seenUrls") or []) if str(u).strip()}
    radar = fetch_radar(plugin_root, since_date=effective_since, seen_urls=seen_urls, do_fetch=do_fetch)
    return {
        "lastUpdate": state,
        "statePath": state_path,
        "sinceDate": effective_since,
        "sources": {"releasesJson": RELEASES_URL, "changelogMd": CHANGELOG_URL},
        "fetchStatus": radar["fetchStatus"],
        **{k: v for k, v in radar.items() if k != "fetchStatus"},
    }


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


def _validate_out_file(raw_path: str, plugin_root: Path) -> Path:
    """Reject --out-file targets inside plugin source or installed plugin root (SEC-001)."""
    resolved = Path(raw_path).expanduser().resolve()
    blocked_roots = (plugin_root.resolve(), REAL_PLUGIN_ROOT.resolve())
    for root in blocked_roots:
        if resolved == root or root in resolved.parents:
            raise ValueError(f"Refusing to write inside plugin root: {resolved}")
    return resolved


def _read_eval_history(history_path: Path) -> list[dict[str, Any]]:
    if not history_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    try:
        for line in history_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                loaded = json.loads(s)
            except ValueError:
                continue
            if isinstance(loaded, dict):
                entries.append(loaded)
    except OSError:
        return []
    return entries


def collect_eval_report(
    plugin_root: Path,
    brain_dir: Path,
    latest: int,
    repo: str,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    rows, _, _, scanned_transcripts, brain_warning = _collect_session_rows(plugin_root, brain_dir, latest, repo)
    overall = _summarize_role(rows)
    retries = sum(1 for r in rows if str(r.get("command") or "").startswith(("fix:", "cont:")))
    history_path = _validate_out_file(str(resolve_data_dir(data_dir) / "eval-history.jsonl"), plugin_root)
    history = _read_eval_history(history_path)
    prev = history[-1] if history else None

    snapshot: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "pluginVersion": resolve_plugin_version(plugin_root) or "unknown",
        "sessions": int(overall.get("sessions") or 0),
        "tokensPerTask": round(float(overall.get("avgUncached") or 0.0), 1),
        "coldPct": round(float(overall.get("coldPct") or 0.0), 1),
        "msCPct": round(float(overall.get("msCPct") or 0.0), 1),
        "avgTurns": round(float(overall.get("avgTurns") or 0.0), 1),
        "retries": int(retries),
    }

    history_path.parent.mkdir(parents=True, exist_ok=True)
    with history_path.open("a", encoding="utf-8") as fh:
        locked = False
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                locked = True
            except OSError:
                locked = False
        try:
            fh.write(json.dumps(snapshot, ensure_ascii=True) + "\n")
            fh.flush()
        finally:
            if locked and fcntl is not None:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass

    deltas: dict[str, float | int | None] = {}
    for key in ("tokensPerTask", "coldPct", "msCPct", "avgTurns", "retries"):
        if prev is None or not isinstance(prev.get(key), (int, float)):
            deltas[key] = None
        elif key == "retries":
            deltas[key] = int(snapshot[key]) - int(prev[key])
        else:
            deltas[key] = round(float(snapshot[key]) - float(prev[key]), 1)

    return {
        "historyPath": str(history_path),
        "entryCount": len(history) + 1,
        "scannedTranscripts": scanned_transcripts,
        "brainWarning": brain_warning,
        "snapshot": snapshot,
        "previous": prev,
        "deltas": deltas,
    }


def _fmt_delta(val: float | int | None, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    if isinstance(val, int):
        return f"{val:+d}{suffix}"
    return f"{val:+.1f}{suffix}"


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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Analyze spec-pipeline token efficiency, harness audit, and AI-dev radar.")
    ap.add_argument("--mode", default=None, choices=["all", "radar", "audit", "tokens", "releases", "eval"])
    ap.add_argument("--latest", type=int, default=20)
    ap.add_argument("--repo", default="")
    ap.add_argument("--since", default="", help="Override lastCheckedDate (YYYY-MM-DD)")
    ap.add_argument("--plugin-root", default=str(DEFAULT_PLUGIN_ROOT))
    ap.add_argument("--brain-dir", default=str(DEFAULT_BRAIN))
    ap.add_argument("--data-dir", default="", help="Override mutable state dir (default: PLUGIN_DATA or sp-data)")
    ap.add_argument("--out-file", default="", help="Optional output file path (must be outside plugin root)")
    ap.add_argument("--fetch", action="store_true", help="Fetch machine-readable radar feeds over HTTP")
    ap.add_argument("--mark-checked", action="store_true", help="Save lastCheckedDate and seenUrls to mutable state dir")
    ap.add_argument("--app-version", default="", help="Optional Antigravity app version override for --mark-checked")
    ap.add_argument("--with-tests", action="store_true", help="Also run unittest discover on plugin tests")
    ap.add_argument("--check-models", action="store_true", help="Check configured limits.models and limits.modelRegistry against live CreateConversation")
    ap.add_argument("--ls-address", default="", help="Override ANTIGRAVITY_LS_ADDRESS for live model check")
    ap.add_argument("--portfolio", action="store_true", help="Run read-only portfolio report across local repositories")
    ap.add_argument("--portfolio-roots", action="append", default=[], help="Comma-separated or repeatable root/repo paths for --portfolio")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args(argv)

    plugin_root = Path(ns.plugin_root).resolve()
    brain_dir = Path(ns.brain_dir)
    data_dir = Path(ns.data_dir) if ns.data_dir.strip() else None

    out_path: Path | None = None
    if ns.out_file.strip():
        try:
            out_path = _validate_out_file(ns.out_file.strip(), plugin_root)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if ns.mode is None:
        if ns.check_models or ns.portfolio:
            mode = "check-models+portfolio" if (ns.check_models and ns.portfolio) else ("check-models" if ns.check_models else "portfolio")
        else:
            mode = "all"
    else:
        mode = ns.mode

    want_tokens = mode in ("all", "tokens", "audit")
    want_radar = mode in ("all", "radar", "releases")
    want_eval = mode == "eval"
    want_model_check = bool(ns.check_models or mode == "audit")
    want_portfolio = bool(ns.portfolio)
    standalone_portfolio = ns.mode is None and ns.portfolio and not ns.check_models

    pruned_rep = prune_stale_guard_states(resolve_data_dir(data_dir), plugin_root) if not standalone_portfolio else None
    tokens_rep = collect_tokens_report(plugin_root, brain_dir, max(0, ns.latest), ns.repo, ns.with_tests) if want_tokens else None
    rel_rep = collect_releases_report(plugin_root, ns.fetch, since_override=ns.since, data_dir=data_dir) if want_radar else None
    model_check_rep = check_live_models(plugin_root, data_dir=data_dir, ls_address=ns.ls_address) if want_model_check else None
    parsed_roots = [Path(p.strip()).expanduser() for raw in (ns.portfolio_roots or []) for p in raw.split(",") if p.strip()]
    portfolio_rep = collect_portfolio_report(parsed_roots or None) if want_portfolio else None
    eval_rep: dict[str, Any] | None = None
    if want_eval:
        try:
            eval_rep = collect_eval_report(plugin_root, brain_dir, max(0, ns.latest), ns.repo, data_dir=data_dir)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    state_saved_to = ""
    if ns.mark_checked:
        prev_state, _ = load_update_state(plugin_root, data_dir=data_dir)
        new_urls = list(prev_state.get("seenUrls") or [])
        detected_ver = ""
        if rel_rep is not None:
            detected_ver = str(rel_rep.get("latestAppVersion") or "")
            for fr in rel_rep.get("feedResults") or []:
                for it in fr.get("items") or []:
                    if it.get("url"):
                        new_urls.append(str(it["url"]))
        saved = save_update_state(
            {
                "pluginVersion": resolve_plugin_version(plugin_root) or prev_state.get("pluginVersion") or "5.0.0",
                "lastCheckedDate": date.today().isoformat(),
                "lastAntigravityAppVersion": ns.app_version.strip() or detected_ver or str(prev_state.get("lastAntigravityAppVersion") or ""),
                "seenUrls": new_urls,
                "notes": f"Checked via sp-update.py --mode {mode}",
            },
            data_dir=data_dir,
            plugin_root=plugin_root,
        )
        state_saved_to = str(saved)

    if ns.json:
        rendered = json.dumps(
            {
                "mode": mode,
                "tokens": tokens_rep,
                "releases": rel_rep,
                "eval": eval_rep,
                "modelCheck": model_check_rep,
                "prunedGuardStates": pruned_rep,
                "portfolio": portfolio_rep,
                "stateSavedTo": state_saved_to,
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    else:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            _print_markdown(
                mode,
                tokens_rep,
                rel_rep,
                state_saved_to=state_saved_to,
                eval_rep=eval_rep,
                model_check_rep=model_check_rep,
                pruned_rep=pruned_rep,
                portfolio_rep=portfolio_rep,
            )
        rendered = buf.getvalue()

    if out_path is not None:
        atomic_write_text(out_path, rendered)
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
