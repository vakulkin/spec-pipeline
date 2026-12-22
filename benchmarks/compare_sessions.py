#!/usr/bin/env python3
"""Compare Antigravity transcript telemetry against benchmarks/baseline-v4.2.0.json."""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = Path(__file__).resolve().parent / "baseline-v4.2.0.json"
DEFAULT_BRAIN = Path.home() / ".gemini" / "antigravity" / "brain"


def _parse_args_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            loaded = json.loads(raw)
            return loaded if isinstance(loaded, dict) else {}
        except ValueError:
            return {}
    return {}


WORKER_PROMPT_PATTERNS = (
    (re.compile(r"^Execute ONLY `([^`]+)`"), "wave:{}"),
    (re.compile(r"^Continue `([^`]+)`"), "cont:{}"),
    (re.compile(r"^Fix deterministic verification failure after `([^`]+)`"), "fix:{}"),
)
WAVE_WORK_RE = re.compile(r"^(?:wave:(?:Stage|Wave|Move)-|fix:|cont:)", re.IGNORECASE)
ABS_PATH_RE = re.compile(r"(/[^\s`\"',:;()<>]+)")


def _collect_ws_paths(text: str, out: set[str]) -> None:
    for m in ABS_PATH_RE.finditer(text):
        p = m.group(1).rstrip(".")
        if "/.gemini/" in p or p.startswith(("/usr/", "/bin/", "/opt/", "/dev/", "/System/")):
            continue
        if len(p) > 2:
            out.add(p)


def _extract_command(raw_content: str) -> str:
    m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", raw_content, re.DOTALL)
    txt = (m.group(1) if m else raw_content).strip()
    for pat, fmt in WORKER_PROMPT_PATTERNS:
        wm = pat.match(txt)
        if wm:
            return fmt.format(wm.group(1))[:24]
    if txt.startswith("Run a strict read-only scoped `/sp-sync"):
        return "wave:sync"
    sp = re.search(r"(/sp-[a-z-]+(?:\s+[^\s<`]+)?)", txt[:80])
    if sp:
        return sp.group(1)[:24]
    cleaned = " ".join(txt.split())
    return cleaned[:24] or "-"


def parse_transcript(tp: Path, label: str = "") -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    with tp.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.strip():
                try:
                    events.append(json.loads(line))
                except ValueError:
                    continue

    turns = uncached_in = cache_read = output = max_ctx = cold_in = prompts = prev_ctx = 0
    model_switches = model_switch_uncached = 0
    sp_context_calls = sp_context_empty = sp_verify_runs = guard_denials = nm_reads = 0
    command = ""
    prev_model: str | None = None
    seen_reads: set[tuple[str, str, str]] = set()
    pre_compact_reads: set[tuple[str, str, str]] = set()
    duplicate_reads = 0
    post_compact_reads = 0
    compacts = 0
    workspace_paths: set[str] = set()

    for i, ev in enumerate(events):
        if ev.get("type") == "CHECKPOINT":
            compacts += 1
            pre_compact_reads.update(seen_reads)
            seen_reads.clear()
        elif ev.get("type") == "USER_INPUT":
            prompts += 1
            raw_ui = str(ev.get("content") or "")
            if not command:
                command = _extract_command(raw_ui)
            _collect_ws_paths(raw_ui, workspace_paths)
        elif ev.get("type") == "PLANNER_RESPONSE":
            turns += 1
            it = int(ev.get("input_tokens") or 0)
            ct = int(ev.get("cache_read_tokens") or 0)
            ot = int(ev.get("output_tokens") or 0)
            uncached_in += it
            cache_read += ct
            output += ot
            ctx = it + ct
            max_ctx = max(max_ctx, ctx)
            m = str(ev.get("model") or "")
            switched = bool(prev_model and m and m != prev_model)
            if switched:
                model_switches += 1
                model_switch_uncached += it
            if turns > 1 and it >= 30_000 and (
                (switched and ct < prev_ctx * 0.5)
                or (prev_ctx >= 30_000 and ct < prev_ctx * 0.5)
            ):
                cold_in += it
            if m:
                prev_model = m
            prev_ctx = ctx

            for tc in ev.get("tool_calls") or []:
                nm = str(tc.get("name") or "")
                args = _parse_args_dict(tc.get("args") or tc.get("arguments"))
                for pk in ("Path", "path", "Cwd", "ScriptPath"):
                    pv = str(args.get(pk) or "").strip().strip('"')
                    if pv.startswith("/"):
                        _collect_ws_paths(pv, workspace_paths)
                if nm == "read_file":
                    fpath = str(args.get("Path") or args.get("path") or "").strip().strip('"')
                    if "node_modules" in fpath:
                        nm_reads += 1
                    key = (fpath, str(args.get("StartLine") or ""), str(args.get("EndLine") or ""))
                    if fpath and key in seen_reads:
                        duplicate_reads += 1
                    elif fpath and key in pre_compact_reads:
                        post_compact_reads += 1
                        seen_reads.add(key)
                    elif fpath:
                        seen_reads.add(key)
                elif nm in ("edit_file", "write_file"):
                    fpath = str(args.get("Path") or args.get("path") or "").strip().strip('"')
                    if fpath:
                        seen_reads = {k for k in seen_reads if k[0] != fpath}
                        pre_compact_reads = {k for k in pre_compact_reads if k[0] != fpath}
                elif nm == "run_command":
                    cmd = str(args.get("CommandLine") or "")
                    _collect_ws_paths(cmd, workspace_paths)
                    if "sp-verify.py" in cmd:
                        sp_verify_runs += 1
                    if "sp-context.py" in cmd:
                        sp_context_calls += 1
                        for j in range(i + 1, min(len(events), i + 6)):
                            if events[j].get("type") == "GENERIC":
                                content = str(events[j].get("content") or "")
                                if "Command output:\n## Context Pack" in content:
                                    after = content.split("Command output:\n## Context Pack", 1)[1].strip()
                                    if not after or after.startswith("Confidence: NONE."):
                                        sp_context_empty += 1
                                    break
        elif ev.get("status") == "ERROR" or ev.get("error"):
            err = str(ev.get("error") or ev.get("content") or "")
            if "pre-tool hook" in err:
                guard_denials += 1

    cid = tp.parent.parent.parent.name
    cmd_out = command or "-"
    if cmd_out.startswith(("wave:", "fix:", "cont:")):
        role = "worker"
    elif prompts == 0:
        role = "sub"
    else:
        role = "main"
    return {
        "label": label or cid[:8],
        "id": cid,
        "command": cmd_out,
        "role": role,
        "workspace_hint": " ".join(sorted(workspace_paths)[:12]),
        "prompts": prompts,
        "turns": turns,
        "uncached_in": uncached_in,
        "cold_in": cold_in,
        "cache_read": cache_read,
        "output": output,
        "max_ctx": max_ctx,
        "model_switches": model_switches,
        "model_switch_uncached": model_switch_uncached,
        "sp_context_calls": sp_context_calls,
        "sp_context_empty": sp_context_empty,
        "sp_verify_runs": sp_verify_runs,
        "guard_denials": guard_denials,
        "nm_reads": nm_reads,
        "duplicate_reads": duplicate_reads,
        "post_compact_reads": post_compact_reads,
        "compacts": compacts,
    }


def _pct_delta(cur: float, base: float) -> str:
    if base == 0:
        return "n/a" if cur == 0 else "+inf"
    d = (cur - base) / base * 100.0
    return f"{d:+.1f}%"


def _fmt_k(val: float) -> str:
    if val >= 1_000_000:
        return f"{val / 1_000_000:.2f}M"
    if val >= 1_000:
        return f"{val / 1_000:.1f}K"
    return f"{int(round(val))}"


def print_baseline_summary(baseline: dict[str, Any]) -> None:
    agg = baseline.get("aggregates") or {}
    tgt = baseline.get("targets") or {}
    print(f"# Baseline v{baseline.get('pluginVersion', '?')} ({baseline.get('repo', '?')}, {baseline.get('capturedAt', '')})")
    print("| Metric | Completed Stage Avg (Stages 1-5) | 8-Session Total | Target |")
    print("| :--- | :---: | :---: | :---: |")
    print(f"| Turns | {agg.get('avgStageTurns', 0)} | {agg.get('totalTurns', 0)} | <= {tgt.get('avgStageTurnsMax', 30)}/stage |")
    print(f"| Uncached Input | {_fmt_k(agg.get('avgStageUncachedIn', 0))} | {_fmt_k(agg.get('totalUncachedIn', 0))} | -{tgt.get('uncachedWasteReductionPct', 30)}% |")
    print(f"| Cache Read | {_fmt_k(agg.get('avgStageCacheRead', 0))} | {_fmt_k(agg.get('totalCacheRead', 0))} | lower |")
    print(f"| Avg Max Ctx | {_fmt_k(agg.get('avgStageMaxCtx', 0))} | - | <= 160K |")
    print(f"| Guard Denials | - | {agg.get('guardDenials', 0)} | {tgt.get('guardDenials', 0)} |")
    print(f"| Empty Context Packs | - | {agg.get('spContextEmpty', 0)} | {tgt.get('spContextEmpty', 0)} |")
    print(f"| Dropped Focus Flags | - | {agg.get('spContextDroppedFocus', 0)} | {tgt.get('spContextDroppedFocus', 0)} |")


def print_comparison(rows: list[dict[str, Any]], baseline: dict[str, Any]) -> None:
    agg = baseline.get("aggregates") or {}
    n = max(1, len(rows))
    avg_turns = sum(r["turns"] for r in rows) / n
    avg_in = sum(r["uncached_in"] for r in rows) / n
    avg_cache = sum(r["cache_read"] for r in rows) / n
    avg_ctx = sum(r["max_ctx"] for r in rows) / n
    tot_denials = sum(r["guard_denials"] for r in rows)
    tot_empty = sum(r["sp_context_empty"] for r in rows)
    tot_nm = sum(r["nm_reads"] for r in rows)
    tot_dup = sum(r["duplicate_reads"] for r in rows)
    tot_cmp_dup = sum(r.get("post_compact_reads", 0) for r in rows)
    tot_cmp = sum(r.get("compacts", 0) for r in rows)

    print(f"# Session Comparison ({len(rows)} sessions vs Baseline v{baseline.get('pluginVersion', '?')})")
    print("| Session | Command | Role | Prompts | Turns | Uncached In | Cold% | Cache Read | Output | Max Ctx | Denials | Empty Ctx | NM Reads | Dup Reads | CmpDup | Cmp |")
    print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in rows:
        cold_pct = (r["cold_in"] / r["uncached_in"] * 100.0) if r["uncached_in"] else 0.0
        print(
            f"| {r['label']} | `{r['command']}` | {r.get('role', 'main')} | {r['prompts']} | {r['turns']} | {_fmt_k(r['uncached_in'])} | {cold_pct:.0f}% | {_fmt_k(r['cache_read'])} "
            f"| {_fmt_k(r['output'])} | {_fmt_k(r['max_ctx'])} | {r['guard_denials']} "
            f"| {r['sp_context_empty']} | {r['nm_reads']} | {r['duplicate_reads']} | {r.get('post_compact_reads', 0)} | {r.get('compacts', 0)} |"
        )
    print("\n## Avg Per Session vs Completed-Stage Baseline")
    print("| KPI | Current Avg/Sum | Baseline v4.2.0 | Delta |")
    print("| :--- | :---: | :---: | :---: |")
    print(f"| Turns / session | {avg_turns:.1f} | {agg.get('avgStageTurns', 0)} | {_pct_delta(avg_turns, float(agg.get('avgStageTurns', 0)))} |")
    print(f"| Uncached In / session | {_fmt_k(avg_in)} | {_fmt_k(agg.get('avgStageUncachedIn', 0))} | {_pct_delta(avg_in, float(agg.get('avgStageUncachedIn', 0)))} |")
    print(f"| Cache Read / session | {_fmt_k(avg_cache)} | {_fmt_k(agg.get('avgStageCacheRead', 0))} | {_pct_delta(avg_cache, float(agg.get('avgStageCacheRead', 0)))} |")
    print(f"| Max Ctx / session | {_fmt_k(avg_ctx)} | {_fmt_k(agg.get('avgStageMaxCtx', 0))} | {_pct_delta(avg_ctx, float(agg.get('avgStageMaxCtx', 0)))} |")
    print(f"| Guard Denials (sum) | {tot_denials} | {agg.get('guardDenials', 0)} | - |")
    print(f"| Empty Context Packs (sum) | {tot_empty} | {agg.get('spContextEmpty', 0)} | - |")
    print(f"| node_modules Reads (sum) | {tot_nm} | 28 | - |")
    print(f"| Duplicate Reads (sum) | {tot_dup} | - | - |")
    print(f"| Post-Compact Re-Reads (sum) | {tot_cmp_dup} | - | - |")
    print(f"| Compactions (sum) | {tot_cmp} | - | - |")

    main_rows = [r for r in rows if r.get("role") == "main"]
    wave_rows = [r for r in rows if WAVE_WORK_RE.match(r.get("command", ""))]
    sync_rows = [r for r in rows if r.get("command") == "wave:sync"]
    if main_rows and wave_rows:
        print("\n## Main vs Autopilot Waves Breakdown")
        print("| Group | Sessions | Avg Turns | Avg Uncached | Avg Cold% | Avg Cache Read | Avg Max Ctx | Denials |")
        print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for gname, grp in (
            ("Main (`/sp-build*`)", main_rows),
            ("Autopilot Waves (`wave`/`fix`/`cont`)", wave_rows),
            ("Post-Wave Sync (`wave:sync`)", sync_rows),
        ):
            if not grp:
                continue
            gn = len(grp)
            g_unc = sum(r["uncached_in"] for r in grp)
            g_cold = (sum(r["cold_in"] for r in grp) / g_unc * 100.0) if g_unc else 0.0
            print(
                f"| {gname} | {gn} | {sum(r['turns'] for r in grp) / gn:.1f} "
                f"| {_fmt_k(g_unc / gn)} | {g_cold:.0f}% "
                f"| {_fmt_k(sum(r['cache_read'] for r in grp) / gn)} "
                f"| {_fmt_k(sum(r['max_ctx'] for r in grp) / gn)} "
                f"| {sum(r['guard_denials'] for r in grp)} |"
            )


def _matches_repo(hint: str, repo_arg: str) -> bool:
    q = repo_arg.strip().lower().rstrip("/")
    if not q or not hint:
        return False
    h = hint.lower()
    if "/" in q:
        return q in h
    return any(tok == q or tok.endswith("/" + q) or ("/" + q + "/") in tok for tok in h.split())


def main() -> int:
    ap = argparse.ArgumentParser(description="Compare Antigravity transcript metrics against baseline.")
    ap.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    ap.add_argument("--brain-dir", default=str(DEFAULT_BRAIN))
    ap.add_argument("--ids", default="", help="Comma-separated conversation IDs")
    ap.add_argument("--latest", type=int, default=0, help="Compare the N most recent conversations with transcripts")
    ap.add_argument("--only-builds", action="store_true", help="Filter sessions to /sp-build* commands")
    ap.add_argument("--repo", default="", help="Filter sessions whose workspace/file paths contain this repo name or path")
    ap.add_argument("--save", default="", help="Optional path to save JSON snapshot")
    ap.add_argument("--self-check", action="store_true", help="Print baseline summary without reading brain directory")
    ns = ap.parse_args()

    baseline = json.loads(Path(ns.baseline).read_text(encoding="utf-8"))
    if ns.self_check or (not ns.ids and ns.latest <= 0):
        print_baseline_summary(baseline)
        return 0

    brain = Path(ns.brain_dir)
    tps: list[Path] = []
    if ns.ids:
        for cid in [c.strip() for c in re.split(r"[,\s]+", ns.ids) if c.strip()]:
            p = brain / cid / ".system_generated" / "logs" / "transcript.jsonl"
            if p.is_file():
                tps.append(p)
    elif ns.latest > 0:
        cands = glob.glob(str(brain / "*" / ".system_generated" / "logs" / "transcript.jsonl"))
        cands_mt: list[tuple[float, str]] = []
        for p_str in cands:
            try:
                cands_mt.append((os.path.getmtime(p_str), p_str))
            except OSError:
                continue
        cands_mt.sort(reverse=True)
        scan_cap = max(ns.latest * 10, 60) if (ns.only_builds or ns.repo) else ns.latest
        tps = [Path(p_str) for _, p_str in cands_mt[:scan_cap]]

    if not tps:
        print("No matching transcripts found.")
        return 1

    rows = [parse_transcript(p) for p in tps]
    if ns.repo:
        rows = [r for r in rows if _matches_repo(r.get("workspace_hint", ""), ns.repo)]
    if ns.only_builds:
        rows = [r for r in rows if r["command"].startswith(("/sp-build", "wave:", "fix:", "cont:"))]
    if ns.latest > 0:
        rows = rows[: ns.latest]
    if not rows:
        print("No matching sessions found.")
        return 1
    print_comparison(rows, baseline)
    if ns.save:
        Path(ns.save).write_text(json.dumps({"sessions": rows}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
