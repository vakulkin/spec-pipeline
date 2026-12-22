#!/usr/bin/env python3
"""Read-only Spec Pipeline telemetry analyzer, self-check runner, and Antigravity release checker."""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

DEFAULT_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BRAIN = Path.home() / ".gemini" / "antigravity" / "brain"
RELEASES_URL = "https://antigravity.google/api/releases.json"
CHANGELOG_URL = "https://antigravity.google/docs/changelog.md"
SP_CMD_RE = re.compile(r"(?<![A-Za-z0-9_-])(/sp-[a-z0-9-]+)", re.IGNORECASE)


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
                m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", raw, re.DOTALL)
                txt = m.group(1) if m else raw
                for cm in SP_CMD_RE.finditer(txt):
                    counts[cm.group(1).lower()] += 1
    except OSError:
        pass
    return counts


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


def collect_tokens_report(plugin_root: Path, brain_dir: Path, latest: int, repo: str, with_tests: bool) -> dict[str, Any]:
    cmp_mod = _load_compare_module(plugin_root)
    rows: list[dict[str, Any]] = []
    cmd_counts: Counter[str] = Counter()

    if brain_dir.is_dir() and latest > 0:
        cands = glob.glob(str(brain_dir / "*" / ".system_generated" / "logs" / "transcript.jsonl"))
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
            cmd_counts.update(_count_commands(tp))
            if len(rows) >= latest:
                break

    by_role: dict[str, dict[str, Any]] = {}
    for role in ("main", "worker", "sub"):
        by_role[role] = _summarize_role([r for r in rows if r.get("role") == role])

    top_burners = sorted(
        rows,
        key=lambda r: int(r.get("uncached_in") or 0),
        reverse=True,
    )[:5]
    top_out = [
        {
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
        }
        for r in top_burners
    ]

    return {
        "sessionCount": len(rows),
        "byRole": by_role,
        "topBurners": top_out,
        "commands": dict(cmd_counts.most_common(12)),
        "selfCheck": run_self_check(plugin_root, with_tests=with_tests),
    }


def collect_releases_report(plugin_root: Path, do_fetch: bool) -> dict[str, Any]:
    state_path = plugin_root / "config" / "last-update.json"
    state: dict[str, Any] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(loaded, dict):
                state = loaded
        except (OSError, ValueError):
            pass

    fetch_status = "skipped (pass --fetch to attempt HTTP)"
    releases_data: Any = None
    if do_fetch:
        max_bytes = 1_048_576
        try:
            req = urllib.request.Request(RELEASES_URL, headers={"User-Agent": "spec-pipeline-updater/5.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw_bytes = resp.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                fetch_status = f"response truncated (> {max_bytes} bytes)"
            else:
                parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                if isinstance(parsed, (dict, list)):
                    releases_data = parsed
                    fetch_status = "ok"
                else:
                    fetch_status = "unexpected JSON payload"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            fetch_status = f"offline/sandboxed ({exc}) - use search_web or BypassSandbox"
        except ValueError as exc:
            fetch_status = f"invalid JSON payload ({exc})"

    return {
        "lastUpdate": state,
        "sources": {"releasesJson": RELEASES_URL, "changelogMd": CHANGELOG_URL},
        "fetchStatus": fetch_status,
        "releases": releases_data,
    }


def _print_markdown(mode: str, tokens_rep: dict[str, Any] | None, rel_rep: dict[str, Any] | None) -> None:
    if tokens_rep is not None:
        print(f"## Token & Efficiency Report (n={tokens_rep['sessionCount']})")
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
            print("| Session | Command | Role | Turns | Uncached In | msC% | Max Ctx | Dup | CmpDup | Compacts |")
            print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
            for r in tokens_rep["topBurners"]:
                print(
                    f"| {r['label']} | `{r['command']}` | {r['role']} | {r['turns']} "
                    f"| {_fmt_k(r['uncachedIn'])} | {r['msCPct']:.1f}% | {_fmt_k(r['maxCtx'])} "
                    f"| {r['dup']} | {r['cmpDup']} | {r['compacts']} |"
                )
        if tokens_rep["commands"]:
            cmd_line = ", ".join(f"`{k}`={v}" for k, v in tokens_rep["commands"].items())
            print(f"\n### Command Usage\n{cmd_line}")
        sc = tokens_rep["selfCheck"]
        print(
            f"\n### Plugin Self-Check\n- {sc['verifyLine']}\n"
            f"- Scripts: {sc['scriptCount']} (max: `{sc['maxScriptFile']}` {sc['maxScriptLoc']} LOC)\n"
            f"- rules/AGENTS.md: {sc['rulesBytes']} B"
        )
        if sc["tests"] is not None:
            status = "PASS" if sc["tests"]["ok"] else "FAIL"
            print(f"- Unit tests: {status} ({sc['tests']['summary']})")

    if rel_rep is not None:
        if tokens_rep is not None:
            print()
        lu = rel_rep["lastUpdate"]
        print("## Antigravity Release Check")
        print(f"- Last checked: `{lu.get('lastCheckedDate', 'unknown')}` (plugin v`{lu.get('pluginVersion', '?')}`)")
        print(f"- Releases JSON: {rel_rep['sources']['releasesJson']}")
        print(f"- Changelog MD: {rel_rep['sources']['changelogMd']}")
        print(f"- Fetch status: {rel_rep['fetchStatus']}")
        if rel_rep["releases"]:
            if isinstance(rel_rep["releases"], dict):
                keys = sorted(rel_rep["releases"].keys())[:8]
                print(f"- Payload keys: {', '.join(keys)}")
            elif isinstance(rel_rep["releases"], list):
                print(f"- Payload items: {len(rel_rep['releases'])}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze spec-pipeline token efficiency and Antigravity release state.")
    ap.add_argument("--mode", default="all", choices=["all", "tokens", "releases"])
    ap.add_argument("--latest", type=int, default=20)
    ap.add_argument("--repo", default="")
    ap.add_argument("--plugin-root", default=str(DEFAULT_PLUGIN_ROOT))
    ap.add_argument("--brain-dir", default=str(DEFAULT_BRAIN))
    ap.add_argument("--fetch", action="store_true", help="Attempt HTTP fetch of Antigravity releases.json")
    ap.add_argument("--with-tests", action="store_true", help="Also run unittest discover on plugin tests")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args()

    plugin_root = Path(ns.plugin_root).resolve()
    brain_dir = Path(ns.brain_dir)
    tokens_rep = collect_tokens_report(plugin_root, brain_dir, max(0, ns.latest), ns.repo, ns.with_tests) if ns.mode in ("all", "tokens") else None
    rel_rep = collect_releases_report(plugin_root, ns.fetch) if ns.mode in ("all", "releases") else None

    if ns.json:
        print(json.dumps({"mode": ns.mode, "tokens": tokens_rep, "releases": rel_rep}, ensure_ascii=False, indent=2))
    else:
        _print_markdown(ns.mode, tokens_rep, rel_rep)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
