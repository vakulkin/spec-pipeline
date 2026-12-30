#!/usr/bin/env python3
"""Domain regression tests split from tests/test_scripts.py (Stage-6)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _test_helpers import (  # noqa: E402, F401
    FAKE_SCANNER,
    PLAN_ONE,
    PLUGIN_ROOT,
    SCRIPTS_DIR,
    _fake_bin_dir,
    _git,
    _init_feature_repo,
    _load_script,
    _logging_exe,
    _make_agent,
    _make_ignore_repo,
    _run_runner,
    _semgrep_rule_structure,
    _write_exe,
    parse_semgrep_results,
    run_script,
    waves,
)


class TestUpdateAndRadar(unittest.TestCase):
    def _write_transcript(self, path: Path, events: list[dict]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    def test_refactor_lens_in_audit_prep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "a.js").write_text("const MAX_RETRY = 3;\n", encoding="utf-8")
            proc = run_script("sp-audit-prep.py", ["digest", str(repo), "--lens", "refactor"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("lens=refactor", proc.stdout)
            self.assertIn("=== dead-code", proc.stdout)

    def test_compare_sessions_separates_post_compact_reads(self) -> None:
        cmp_path = PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"
        spec = importlib.util.spec_from_file_location("sp_cmp_v5", cmp_path)
        assert spec and spec.loader
        cmp_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cmp_mod)
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "conv1" / ".system_generated" / "logs" / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-build Stage-1</USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 1000, "cache_read_tokens": 0, "tool_calls": [
                    {"name": "read_file", "args": {"Path": "/tmp/a.py"}},
                    {"name": "read_file", "args": {"Path": "/tmp/a.py"}},
                ]},
                {"type": "CHECKPOINT", "content": "compact"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 1000, "cache_read_tokens": 0, "tool_calls": [
                    {"name": "read_file", "args": {"Path": "/tmp/a.py"}},
                ]},
            ])
            row = cmp_mod.parse_transcript(tp)
            self.assertEqual(row["duplicate_reads"], 1)
            self.assertEqual(row["post_compact_reads"], 1)
            self.assertEqual(row["compacts"], 1)

    def test_sp_update_tokens_mode_and_releases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            tp = brain / "convA" / ".system_generated" / "logs" / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-sync all</USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 150_000, "cache_read_tokens": 10_000, "output_tokens": 500, "model": "m1"},
            ])
            proc = run_script("sp-update.py", ["--mode", "tokens", "--plugin-root", str(PLUGIN_ROOT), "--brain-dir", str(brain)])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("sp-verify: PASS", proc.stdout)
            self.assertIn("`/sp-sync`=1", proc.stdout)

            rel_proc = run_script("sp-update.py", ["--mode", "releases", "--plugin-root", str(PLUGIN_ROOT)])
            self.assertEqual(rel_proc.returncode, 0, rel_proc.stdout + rel_proc.stderr)
            self.assertIn("antigravity.google/api/releases.json", rel_proc.stdout)

    def test_sp_update_brain_warning_latest_summary_and_guard_loc(self) -> None:
        upd = _load_script("sp_update_enh", "sp-update.py")
        guard = _load_script("sp_guard_reexp", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            empty_brain = Path(td) / "empty_brain"
            empty_brain.mkdir()
            empty_proc = run_script(
                "sp-update.py",
                ["--mode", "tokens", "--plugin-root", str(PLUGIN_ROOT), "--brain-dir", str(empty_brain)],
            )
            self.assertEqual(empty_proc.returncode, 0, empty_proc.stdout + empty_proc.stderr)
            self.assertIn("> Warning: 0 transcripts visible under brain_dir", empty_proc.stdout)

            pop_brain = Path(td) / "pop_brain"
            tp = pop_brain / "convX" / ".system_generated" / "logs" / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-plan demo</USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 1000, "cache_read_tokens": 0, "output_tokens": 50, "model": "m1"},
            ])
            filt_proc = run_script(
                "sp-update.py",
                ["--mode", "tokens", "--repo", "nonexistent-repo-xyz", "--plugin-root", str(PLUGIN_ROOT), "--brain-dir", str(pop_brain)],
            )
            self.assertEqual(filt_proc.returncode, 0, filt_proc.stdout + filt_proc.stderr)
            self.assertIn("(n=0)", filt_proc.stdout)
            self.assertNotIn("> Warning: 0 transcripts visible under brain_dir", filt_proc.stdout)

        buf = io.StringIO()
        rel_rep = {
            "lastUpdate": {"lastCheckedDate": "2026-12-27", "pluginVersion": "5.0.0"},
            "sources": {"releasesJson": "https://example.test/releases.json", "changelogMd": "https://example.test/changelog.md"},
            "fetchStatus": "ok",
            "releases": {
                "latest": {
                    "hub": {"version": "2.43.1", "date": "2026-12-24"},
                    "cli": {"version": "1.5.30", "date": "2026-12-12"},
                }
            },
        }
        with contextlib.redirect_stdout(buf):
            upd._print_markdown("releases", None, rel_rep)
        self.assertIn("- Latest: hub=2.43.1 (2026-12-24), cli=1.5.30 (2026-12-12)", buf.getvalue())

        buf_fallback = io.StringIO()
        rel_fallback = {**rel_rep, "releases": {"schemaVersion": 1, "products": []}}
        with contextlib.redirect_stdout(buf_fallback):
            upd._print_markdown("releases", None, rel_fallback)
        self.assertIn("- Payload keys:", buf_fallback.getvalue())

        guard_lines = (PLUGIN_ROOT / "scripts" / "sp-guard.py").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(guard_lines), 760)
        self.assertEqual(guard.detect_destructive_git("git reset --hard"), "git reset --hard")
        self.assertTrue(guard.is_affirmative_opt_in("run with /swarm", "/swarm"))

    def test_sp_update_count_commands_filters_noise_and_subagents(self) -> None:
        upd = _load_script("sp_update_cnt", "sp-update.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tp_main = root / "main.jsonl"
            self._write_transcript(tp_main, [
                {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-plan PMOTK-99</USER_REQUEST>"},
                {"type": "USER_INPUT", "content": "<USER_REQUEST>Please explain what /sp-ship did earlier and check /sp-tasks-</USER_REQUEST>"},
                {"type": "USER_INPUT", "content": 'Please run this.\n<SKILL>The user requested you read and use the "sp-debug" skill.</SKILL>'},
                {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-sync all</USER_REQUEST>"},
            ])
            counts = upd._count_commands(tp_main)
            self.assertEqual(dict(counts), {"/sp-plan": 1, "/sp-debug": 1, "/sp-sync": 1})

            tp_sub = root / "sub.jsonl"
            self._write_transcript(tp_sub, [
                {"type": "USER_INPUT", "content": "You are a subagent running /sp-build Stage-1"},
                {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-build Stage-1</USER_REQUEST>"},
            ])
            self.assertEqual(dict(upd._count_commands(tp_sub)), {})

    def test_sp_radar_parsers_delta_filtering_and_state_precedence(self) -> None:
        radar = _load_script("sp_radar_u", "_sp_radar.py")

        rss_xml = """<rss version="2.0"><channel><title>Feed</title>
        <item><title>MCP Tool Annotations</title><link>https://example.test/1</link>
        <pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate><description>&lt;p&gt;New mcp spec&lt;/p&gt;</description></item>
        <item><title>Old Post</title><link>https://example.test/old</link>
        <pubDate>Sun, 01 Nov 2026 10:00:00 GMT</pubDate><description>Old stuff</description></item>
        </channel></rss>"""
        rss_items, _ = radar.parse_feed_items(rss_xml, "rss", {})
        self.assertEqual(len(rss_items), 2)
        self.assertEqual(rss_items[0]["date"], "2026-12-29")
        self.assertEqual(rss_items[0]["summary"], "New mcp spec")

        atom_xml = """<feed xmlns="http://www.w3.org/2005/Atom">
        <entry><title>Harness Loops</title><link rel="alternate" href="https://example.test/a1"/>
        <updated>2026-12-28T12:00:00Z</updated><summary>Agent harness notes</summary></entry>
        </feed>"""
        atom_items, _ = radar.parse_feed_items(atom_xml, "atom", {})
        self.assertEqual(len(atom_items), 1)
        self.assertEqual(atom_items[0]["url"], "https://example.test/a1")
        self.assertEqual(atom_items[0]["date"], "2026-12-28")

        rel_json = json.dumps({
            "latest": {"hub": {"version": "2.44.0", "date": "2026-12-28"}, "cli": {"version": "1.6.0", "date": "2026-12-27"}},
            "releases": [{"product": "hub", "version": "2.44.0", "date": "2026-12-28", "url": "/changelog", "description": "Radar launch"}],
        })
        json_items, meta = radar.parse_feed_items(rel_json, "json", {})
        self.assertEqual(meta["latestAppVersion"], "2.44.0")
        self.assertEqual(json_items[0]["url"], "https://antigravity.google/changelog")

        md_txt = "## v1.2.0 (2026-12-28)\n- Added hook timeout\n## Undated Section A\n- A\n## Undated Section B\n- B\n## Undated Section C\n- C\n"
        md_items, _ = radar.parse_feed_items(md_txt, "markdown", {"url": "https://example.test/cl"})
        self.assertEqual(md_items[0]["date"], "2026-12-28")
        self.assertIn("#v1-2-0-2026-12-28", md_items[0]["url"])

        filtered = radar.filter_delta_items(
            rss_items, since_date="2026-12-01", seen_urls=set(), keywords=["mcp"], max_items=5, fetch_method="rss"
        )
        self.assertEqual([it["url"] for it in filtered], ["https://example.test/1"])
        self.assertEqual(
            radar.filter_delta_items(rss_items, since_date="2026-12-01", seen_urls={"https://example.test/1"}, keywords=["mcp"]),
            [],
        )
        self.assertEqual(
            radar.filter_delta_items([{"title": "cmpxchg", "url": "https://example.test/x", "date": "2026-12-29", "summary": ""}], since_date="2026-12-01", seen_urls=set(), keywords=["mcp"]),
            [],
        )
        dateless_md = radar.filter_delta_items(md_items[1:], since_date="2026-12-01", seen_urls=set(), keywords=[], max_items=5, fetch_method="markdown")
        self.assertEqual(len(dateless_md), 2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugin"
            (pr / "config").mkdir(parents=True)
            (pr / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": "2026-12-20", "pluginVersion": "5.0.0"}), encoding="utf-8")
            dd = root / "sp-data"

            st0, p0 = radar.load_update_state(pr, data_dir=dd)
            self.assertEqual(st0["lastCheckedDate"], "2026-12-20")
            self.assertEqual(Path(p0), pr / "config" / "last-update.json")

            saved = radar.save_update_state(
                {"lastCheckedDate": "2026-12-28", "seenUrls": ["u1", "u1", "u2"], "lastAntigravityAppVersion": "2.44.0"},
                data_dir=dd,
            )
            self.assertEqual(saved, dd / "last-update.json")
            st1, p1 = radar.load_update_state(pr, data_dir=dd)
            self.assertEqual(st1["lastCheckedDate"], "2026-12-28")
            self.assertEqual(st1["seenUrls"], ["u1", "u2"])
            self.assertEqual(Path(p1), dd / "last-update.json")

            (pr / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": "2026-12-30"}), encoding="utf-8")
            st2, p2 = radar.load_update_state(pr, data_dir=dd)
            self.assertEqual(st2["lastCheckedDate"], "2026-12-30")
            self.assertEqual(Path(p2), pr / "config" / "last-update.json")

    def test_sp_harness_audit_checks_ceilings_tools_and_mcp(self) -> None:
        audit = _load_script("sp_harness_audit_u", "_sp_harness_audit.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugin"
            cfg = root / "cfg"
            (pr / "rules").mkdir(parents=True)
            (pr / "skills" / "demo").mkdir(parents=True)
            (pr / "agents").mkdir(parents=True)
            (pr / "scripts").mkdir(parents=True)
            cfg.mkdir(parents=True)

            (pr / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            (pr / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\ndescription: Short desc\n---\nBody\n", encoding="utf-8")
            (pr / "agents" / "sp-cold-eyes.md").write_text("---\ntools: [read_file]\n---\n", encoding="utf-8")
            (pr / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"command": "python3 sp-guard.py", "timeout": 10}]}}), encoding="utf-8")
            (pr / "scripts" / "ok.py").write_text("x = 1\n", encoding="utf-8")
            (cfg / "mcp_config.json").write_text(json.dumps({"mcpServers": {"srv": {"serverUrl": "https://x", "timeoutSeconds": 10, "eager": False}}}), encoding="utf-8")

            res_ok = audit.run_harness_audit(pr, config_dir=cfg)
            self.assertEqual(res_ok["failCount"], 0)
            self.assertEqual(res_ok["warnCount"], 0)
            self.assertEqual(res_ok["passCount"], 6)

            (pr / "agents" / "sp-cold-eyes.md").write_text("---\ntools: [read_file, edit_file, bogus_tool]\n---\n", encoding="utf-8")
            (pr / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"command": "BypassSandbox", "timeout": 45}]}}), encoding="utf-8")
            (cfg / "mcp_config.json").write_text(json.dumps({"mcpServers": {"srv": {"url": "https://x", "eager": True}}}), encoding="utf-8")
            (pr / "scripts" / "big.py").write_text("\n" * 805, encoding="utf-8")

            res_bad = audit.run_harness_audit(pr, config_dir=cfg)
            by_id = {c["id"]: c for c in res_bad["checks"]}
            self.assertEqual(by_id["agents-tools-and-readonly"]["status"], "FAIL")
            self.assertEqual(by_id["script-loc-budget"]["status"], "FAIL")
            self.assertEqual(by_id["hooks-hygiene"]["status"], "WARN")
            self.assertIn("BypassSandbox", by_id["hooks-hygiene"]["detail"])
            self.assertEqual(by_id["mcp-hygiene"]["status"], "WARN")
            self.assertIn("eager=true", by_id["mcp-hygiene"]["detail"])

        live_audit = audit.run_harness_audit(PLUGIN_ROOT, config_dir=Path("/nonexistent-cfg-dir-xyz"))
        self.assertEqual(live_audit["failCount"], 0)

    def test_sp_update_modes_mark_checked_and_sandbox_warning(self) -> None:
        upd = _load_script("sp_update_v51", "sp-update.py")
        bundled_cfg = PLUGIN_ROOT / "config" / "last-update.json"
        bundled_before = bundled_cfg.read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            empty_brain = root / "empty_brain"
            empty_brain.mkdir()
            data_dir = root / "sp-data"

            audit_proc = run_script(
                "sp-update.py",
                ["--mode", "audit", "--plugin-root", str(PLUGIN_ROOT), "--brain-dir", str(empty_brain)],
            )
            self.assertEqual(audit_proc.returncode, 0, audit_proc.stdout + audit_proc.stderr)
            self.assertIn("> Warning: 0 transcripts visible under brain_dir", audit_proc.stdout)
            self.assertIn("### Harness Audit (", audit_proc.stdout)
            self.assertIn("0 FAIL)", audit_proc.stdout)
            self.assertNotIn("## Antigravity & AI-Dev Radar", audit_proc.stdout)

            radar_proc = run_script(
                "sp-update.py",
                [
                    "--mode", "radar",
                    "--plugin-root", str(PLUGIN_ROOT),
                    "--data-dir", str(data_dir),
                    "--since", "2026-12-01",
                    "--mark-checked",
                    "--json",
                ],
            )
            self.assertEqual(radar_proc.returncode, 0, radar_proc.stdout + radar_proc.stderr)
            payload = json.loads(radar_proc.stdout)
            self.assertEqual(payload["mode"], "radar")
            self.assertIsNone(payload["tokens"])
            self.assertEqual(payload["releases"]["sinceDate"], "2026-12-01")
            self.assertEqual(Path(payload["stateSavedTo"]), data_dir / "last-update.json")
            self.assertTrue((data_dir / "last-update.json").is_file())
            self.assertEqual(bundled_cfg.read_text(encoding="utf-8"), bundled_before)

            with mock.patch("os.listdir", side_effect=PermissionError("sandbox blocked")):
                rep = upd.collect_tokens_report(PLUGIN_ROOT, empty_brain, latest=5, repo="", with_tests=False)
            self.assertIn("brain_dir unreadable in sandbox", rep["brainWarning"])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                upd._print_markdown("tokens", rep, None)
            self.assertIn("> Warning: brain_dir unreadable in sandbox", buf.getvalue())

    def test_workspace_rules_audit_valid_malformed_and_oversized(self) -> None:
        audit = _load_script("sp_harness_audit_wr", "_sp_harness_audit.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugins" / "spec-pipeline"
            (pr / "rules").mkdir(parents=True)
            (pr / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            ws = root / "ws"
            ws.mkdir()

            # No .agents/rules/ -> PASS
            res_none = audit.run_harness_audit(pr, config_dir=root / "no-cfg", workspace_root=ws)
            self.assertEqual({c["id"]: c for c in res_none["checks"]}["workspace-rules"]["status"], "PASS")

            rules_dir = ws / ".agents" / "rules"
            rules_dir.mkdir(parents=True)
            (rules_dir / "py.md").write_text("---\nglobs: \"**/*.py\"\n---\nUse type hints.\n", encoding="utf-8")
            (rules_dir / "ts.md").write_text("---\nglobs:\n  - \"src/**/*.ts\"\n---\nStrict TS.\n", encoding="utf-8")
            (rules_dir / "review.md").write_text("---\ntrigger: model_decision\ndescription: Review guide\n---\nCheck edge cases.\n", encoding="utf-8")
            res_ok = audit.run_harness_audit(pr, config_dir=root / "no-cfg", workspace_root=ws)
            self.assertEqual({c["id"]: c for c in res_ok["checks"]}["workspace-rules"]["status"], "PASS")

            # Malformed frontmatter -> WARN naming file
            (rules_dir / "broken.md").write_text("---\nglobs: \"*.js\"\nunclosed frontmatter\n", encoding="utf-8")
            res_bad_fm = audit.run_harness_audit(pr, config_dir=root / "no-cfg", workspace_root=ws)
            chk_fm = {c["id"]: c for c in res_bad_fm["checks"]}["workspace-rules"]
            self.assertIn(chk_fm["status"], ("WARN", "FAIL"))
            self.assertIn("broken.md", chk_fm["detail"])

            # Missing globs / trigger: model_decision -> WARN naming file
            (rules_dir / "broken.md").unlink()
            (rules_dir / "unscoped.md").write_text("---\ndescription: Always on\n---\nOops.\n", encoding="utf-8")
            res_unscoped = audit.run_harness_audit(pr, config_dir=root / "no-cfg", workspace_root=ws)
            chk_un = {c["id"]: c for c in res_unscoped["checks"]}["workspace-rules"]
            self.assertIn(chk_un["status"], ("WARN", "FAIL"))
            self.assertIn("unscoped.md", chk_un["detail"])

            # Oversized (> 24000 B) -> FAIL naming file
            (rules_dir / "unscoped.md").unlink()
            (rules_dir / "huge.md").write_text("---\ntrigger: model_decision\n---\n" + ("x" * 24050), encoding="utf-8")
            res_big = audit.run_harness_audit(pr, config_dir=root / "no-cfg", workspace_root=ws)
            chk_big = {c["id"]: c for c in res_big["checks"]}["workspace-rules"]
            self.assertEqual(chk_big["status"], "FAIL")
            self.assertIn("huge.md", chk_big["detail"])

    def test_sp_update_eval_history_deltas_and_out_file_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugin"
            (pr / "config").mkdir(parents=True)
            (pr / "benchmarks").mkdir(parents=True)
            (pr / "benchmarks" / "compare_sessions.py").write_text(
                (PLUGIN_ROOT / "benchmarks" / "compare_sessions.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (pr / "plugin.json").write_text(json.dumps({"name": "spec-pipeline", "version": "5.2.0"}), encoding="utf-8")
            bundled_path = pr / "config" / "last-update.json"
            bundled_raw = json.dumps({"lastCheckedDate": "2026-12-20", "pluginVersion": "5.0.0"})
            bundled_path.write_text(bundled_raw, encoding="utf-8")
            (pr / "config" / "update-sources.json").write_text(json.dumps({"sources": []}), encoding="utf-8")

            brain = root / "brain"
            self._write_transcript(
                brain / "s1" / ".system_generated" / "logs" / "transcript.jsonl",
                [
                    {"type": "USER_INPUT", "content": "<USER_REQUEST>/sp-build Stage-1</USER_REQUEST>"},
                    {"type": "PLANNER_RESPONSE", "input_tokens": 10000, "cache_read_tokens": 0, "output_tokens": 100, "model": "m1"},
                    {"type": "PLANNER_RESPONSE", "input_tokens": 40000, "cache_read_tokens": 0, "output_tokens": 100, "model": "m2"},
                ],
            )
            dd = root / "sp-data"

            p1 = run_script("sp-update.py", ["--mode", "eval", "--plugin-root", str(pr), "--brain-dir", str(brain), "--data-dir", str(dd)])
            self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
            self.assertIn("## Eval Telemetry Snapshot", p1.stdout)
            self.assertIn("| tokens/task |", p1.stdout)
            self.assertIn("| Cold% |", p1.stdout)
            self.assertIn("| msC% |", p1.stdout)
            self.assertIn("| avgTurns |", p1.stdout)
            self.assertIn("| retries |", p1.stdout)

            # Add a retry session before second run so delta changes
            self._write_transcript(
                brain / "s2" / ".system_generated" / "logs" / "transcript.jsonl",
                [
                    {"type": "USER_INPUT", "content": "Fix deterministic verification failure after `Stage-1`"},
                    {"type": "PLANNER_RESPONSE", "input_tokens": 10000, "cache_read_tokens": 0, "output_tokens": 50, "model": "m1"},
                ],
            )
            p2 = run_script("sp-update.py", ["--mode", "eval", "--plugin-root", str(pr), "--brain-dir", str(brain), "--data-dir", str(dd)])
            self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
            self.assertIn("entries=2", p2.stdout)
            self.assertIn("+1", p2.stdout)

            hist_path = dd / "eval-history.jsonl"
            lines = [ln for ln in hist_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            required_keys = {"timestamp", "pluginVersion", "sessions", "tokensPerTask", "coldPct", "msCPct", "avgTurns", "retries"}
            row1, row2 = json.loads(lines[0]), json.loads(lines[1])
            self.assertTrue(required_keys.issubset(row1.keys()))
            self.assertEqual(row1["pluginVersion"], "5.2.0")
            self.assertEqual(row1["sessions"], 1)
            self.assertEqual(row1["retries"], 0)
            self.assertEqual(row2["sessions"], 2)
            self.assertEqual(row2["retries"], 1)
            # config/last-update.json untouched
            self.assertEqual(bundled_path.read_text(encoding="utf-8"), bundled_raw)

            # SEC-001: --out-file inside plugin root rejected
            bad_out = run_script("sp-update.py", ["--mode", "radar", "--plugin-root", str(pr), "--data-dir", str(dd), "--out-file", str(pr / "radar-bad.md")])
            self.assertNotEqual(bad_out.returncode, 0)
            self.assertFalse((pr / "radar-bad.md").exists())

            # --out-file outside plugin root succeeds
            good_out_path = dd / "radar-latest.md"
            good_out = run_script("sp-update.py", ["--mode", "radar", "--plugin-root", str(pr), "--data-dir", str(dd), "--out-file", str(good_out_path)])
            self.assertEqual(good_out.returncode, 0, good_out.stdout + good_out.stderr)
            self.assertTrue(good_out_path.is_file())
            self.assertIn("## Antigravity & AI-Dev Radar", good_out_path.read_text(encoding="utf-8"))

    def test_sp_update_live_model_drift_check_unreachable_and_csrf_scrub(self) -> None:
        import errno
        import http.client
        import http.server
        import socket
        import threading

        secret = "csrf-secret-value-987654"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugin"
            (pr / "config").mkdir(parents=True)
            (pr / "rules").mkdir(parents=True)
            (pr / "skills" / "demo").mkdir(parents=True)
            (pr / "benchmarks").mkdir(parents=True)
            (pr / "scripts").mkdir(parents=True)
            (pr / "plugin.json").write_text(json.dumps({"name": "spec-pipeline", "version": "5.3.0"}), encoding="utf-8")
            (pr / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            (pr / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\ndescription: Short\n---\nBody\n", encoding="utf-8")
            (pr / "scripts" / "ok.py").write_text("x = 1\n", encoding="utf-8")
            (pr / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": "2026-12-20", "pluginVersion": "5.3.0"}), encoding="utf-8")
            (pr / "config" / "update-sources.json").write_text(json.dumps({"sources": []}), encoding="utf-8")
            (pr / "benchmarks" / "compare_sessions.py").write_text(
                (PLUGIN_ROOT / "benchmarks" / "compare_sessions.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            policy = {
                "schema": "spec-pipeline-guard-policy",
                "limits": {
                    "models": {
                        "worker": "Gemini Helium (High)",
                        "retry": "Gemini Neon (High)",
                        "sync": "Gemini Helium (Medium)",
                        "handoff": "Orchestrator (Neon)",
                    },
                    "modelRegistry": {
                        "validDisplayNames": [
                            "Gemini Helium (High)",
                            "Gemini Helium (Medium)",
                            "Gemini Neon (High)",
                            "Orchestrator (Neon)",
                        ],
                        "handoffSlugMap": {
                            "Gemini Helium (High)": "gemini-helium-high",
                            "Gemini Helium (Medium)": "gemini-helium-medium",
                            "Gemini Neon (High)": "gemini-neon-high",
                            "Orchestrator (Neon)": "orchestrator-neon",
                        },
                    },
                },
            }
            (pr / "config" / "guard-policy.json").write_text(json.dumps(policy), encoding="utf-8")
            empty_brain = root / "empty-brain"
            empty_brain.mkdir()
            dd = root / "sp-data"

            recorded: list[dict] = []
            resp_holder = {
                "code": 400,
                "body": {
                    "code": "invalid_argument",
                    "message": f"unknown model (tok={secret}); available models: gemini-helium-high, gemini-neon-high, gemini-brand-new",
                },
            }

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(length).decode("utf-8", errors="replace")
                    recorded.append({
                        "path": self.path,
                        "proto": self.headers.get("Connect-Protocol-Version"),
                        "csrf": self.headers.get("x-antigravity-csrf-token"),
                        "body": json.loads(raw) if raw else {},
                    })
                    payload = json.dumps(resp_holder["body"]).encode("utf-8")
                    self.send_response(int(resp_holder["code"]))
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    return

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                addr = f"127.0.0.1:{port}"
                env = {"ANTIGRAVITY_CSRF_TOKEN": secret, "ANTIGRAVITY_LS_ADDRESS": ""}
                loopback_blocked = False
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        pass
                except OSError as exc:
                    if exc.errno in (errno.EPERM, errno.EACCES):
                        loopback_blocked = True

                upd_mod = _load_script("sp_update_live_models_int", "sp-update.py")

                def _invoke_update(args: list[str], env_map: dict[str, str]) -> subprocess.CompletedProcess[str]:
                    if not loopback_blocked:
                        return run_script("sp-update.py", args, env=env_map)

                    def _socketpair_connect(conn: http.client.HTTPConnection) -> None:
                        client_sock, server_sock = socket.socketpair()
                        conn.sock = client_sock
                        threading.Thread(
                            target=srv.process_request,
                            args=(server_sock, ("127.0.0.1", 0)),
                            daemon=True,
                        ).start()

                    out_buf, err_buf = io.StringIO(), io.StringIO()
                    with (
                        mock.patch.dict(os.environ, env_map, clear=False),
                        mock.patch.object(http.client.HTTPConnection, "connect", _socketpair_connect),
                        contextlib.redirect_stdout(out_buf),
                        contextlib.redirect_stderr(err_buf),
                    ):
                        rc = upd_mod.main(args)
                    return subprocess.CompletedProcess(["sp-update.py", *args], rc, out_buf.getvalue(), err_buf.getvalue())

                p_drift = _invoke_update(
                    ["--check-models", "--json", "--plugin-root", str(pr), "--data-dir", str(dd), "--ls-address", addr],
                    env,
                )
                self.assertEqual(p_drift.returncode, 0, p_drift.stdout + p_drift.stderr)
                self.assertNotIn(secret, p_drift.stdout)
                self.assertNotIn(secret, p_drift.stderr)
                self.assertTrue(recorded)
                self.assertEqual(recorded[-1]["path"], "/product.v1.ConversationService/CreateConversation")
                self.assertEqual(recorded[-1]["proto"], "1")
                self.assertEqual(recorded[-1]["csrf"], secret)
                self.assertEqual(recorded[-1]["body"].get("model"), "__sp_invalid_model_probe__")

                data = json.loads(p_drift.stdout)
                mc = data["modelCheck"]
                self.assertTrue(mc["reachable"])
                self.assertTrue(mc["drift"])
                self.assertEqual(mc["status"], "FAIL")
                stale_models = " ".join(mc["staleModels"])
                self.assertIn("handoff=Orchestrator (Neon)", stale_models)
                self.assertIn("sync=Gemini Helium (Medium)", stale_models)
                stale_reg = " ".join(mc["staleRegistry"])
                self.assertIn("Orchestrator (Neon)", stale_reg)
                self.assertIn("orchestrator-neon", stale_reg)
                self.assertEqual(mc["missingFromRegistry"], ["gemini-brand-new"])

                # --mode audit includes live model drift check without breaking harness audit pass count
                p_audit = _invoke_update(
                    ["--mode", "audit", "--plugin-root", str(pr), "--brain-dir", str(empty_brain), "--data-dir", str(dd), "--ls-address", addr],
                    env,
                )
                self.assertEqual(p_audit.returncode, 0, p_audit.stdout + p_audit.stderr)
                self.assertIn("## Live Model Drift Check", p_audit.stdout)
                self.assertIn("handoff=Orchestrator (Neon)", p_audit.stdout)
                self.assertIn("### Harness Audit (", p_audit.stdout)
                self.assertIn("0 FAIL)", p_audit.stdout)
                self.assertNotIn(secret, p_audit.stdout)
                self.assertNotIn(secret, p_audit.stderr)

                # Clean match when all configured slugs are returned
                resp_holder["body"] = {
                    "code": "invalid_argument",
                    "message": "unknown model; available models: gemini-helium-high, gemini-helium-medium, gemini-neon-high, orchestrator-neon",
                }
                p_clean = _invoke_update(
                    ["--check-models", "--json", "--plugin-root", str(pr), "--data-dir", str(dd), "--ls-address", addr],
                    env,
                )
                self.assertEqual(p_clean.returncode, 0, p_clean.stdout + p_clean.stderr)
                mc_clean = json.loads(p_clean.stdout)["modelCheck"]
                self.assertEqual(mc_clean["status"], "PASS")
                self.assertFalse(mc_clean["drift"])
                self.assertEqual(mc_clean["staleModels"], [])
                self.assertEqual(mc_clean["staleRegistry"], [])
                self.assertEqual(mc_clean["missingFromRegistry"], [])

                # Unset ANTIGRAVITY_LS_ADDRESS skips cleanly
                p_unset = run_script(
                    "sp-update.py",
                    ["--check-models", "--json", "--plugin-root", str(pr), "--data-dir", str(dd)],
                    env=env,
                )
                self.assertEqual(p_unset.returncode, 0, p_unset.stdout + p_unset.stderr)
                mc_unset = json.loads(p_unset.stdout)["modelCheck"]
                self.assertEqual(mc_unset["status"], "SKIP")
                self.assertFalse(mc_unset["reachable"])
                self.assertNotIn(secret, p_unset.stdout + p_unset.stderr)
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=3)

            # Unbound loopback port skips cleanly
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                dead_port = sock.getsockname()[1]
            p_dead = run_script(
                "sp-update.py",
                ["--check-models", "--json", "--plugin-root", str(pr), "--data-dir", str(dd), "--ls-address", f"127.0.0.1:{dead_port}"],
                env={"ANTIGRAVITY_CSRF_TOKEN": secret, "ANTIGRAVITY_LS_ADDRESS": ""},
            )
            self.assertEqual(p_dead.returncode, 0, p_dead.stdout + p_dead.stderr)
            mc_dead = json.loads(p_dead.stdout)["modelCheck"]
            self.assertEqual(mc_dead["status"], "SKIP")
            self.assertFalse(mc_dead["reachable"])
            self.assertNotIn(secret, p_dead.stdout + p_dead.stderr)

    def test_live_models_trailing_error_id_and_real_policy_slugs(self) -> None:
        import urllib.error

        audit = _load_script("sp_harness_audit_errid", "_sp_harness_audit.py")
        cases = [
            (
                "unknown model; available models: gemini-helium-high, gemini-helium-tiered-high (error ID: 130a7d829e8645de8734ab4e28a27b8d)",
                ["gemini-helium-high", "gemini-helium-tiered-high"],
            ),
            (
                "available models: gemini-4-neon-high, gemini-helium-tiered-high (error ID: abc).",
                ["gemini-4-neon-high", "gemini-helium-tiered-high"],
            ),
            (
                "available models: gemini-4-neon-high, gemini-helium-tiered-high (request ID: req-1)",
                ["gemini-4-neon-high", "gemini-helium-tiered-high"],
            ),
            (
                "available models: gemini-4-neon-high, gemini-helium-tiered-high [error ID: brk-1]",
                ["gemini-4-neon-high", "gemini-helium-tiered-high"],
            ),
            (
                "available models: gemini-4-neon-high, gemini-helium-tiered-high; error ID: semi-1",
                ["gemini-4-neon-high", "gemini-helium-tiered-high"],
            ),
            (
                "available models: gemini-4-neon-high, gemini-helium-tiered-high (error ID: a, trace ID: b)",
                ["gemini-4-neon-high", "gemini-helium-tiered-high"],
            ),
            (
                "available models: Gemini Helium (High), Gemini Neon (High) (error ID: xyz-9)",
                ["Gemini Helium (High)", "Gemini Neon (High)"],
            ),
        ]
        for raw, expected in cases:
            self.assertEqual(audit._extract_available_models(raw), expected, raw)

        live_slugs = [
            "claude-opus-5-5-high",
            "claude-opus-5-5-low",
            "claude-opus-5-5-medium",
            "claude-sonnet-5-5-high",
            "claude-sonnet-5-5-low",
            "claude-sonnet-5-5-medium",
            "gemini-3.5-flash-lite",
            "gemini-3.8-flash-tiered",
            "gemini-4-carbon-high",
            "gemini-4-carbon-low",
            "gemini-4-carbon-medium",
            "gemini-4-hydrogen-high",
            "gemini-4-hydrogen-low",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-tiered-high",
            "gemini-4-hydrogen-tiered-xhigh",
            "gemini-4-hydrogen-xhigh",
            "gemini-4-neon-high",
            "gemini-4-neon-low",
            "gemini-4-neon-medium",
            "gemini-4-neon-xhigh",
            "gemini-helium-high",
            "gemini-helium-low",
            "gemini-helium-medium",
            "gemini-helium-tiered-high",
        ]
        body = json.dumps({
            "code": "invalid_argument",
            "message": f"unknown model; available models: {', '.join(live_slugs)} (error ID: 130a7d829e8645de8734ab4e28a27b8d)",
        }).encode("utf-8")

        class _ErrOpener:
            def open(self, *_a, **_kw):
                raise urllib.error.HTTPError(
                    "http://127.0.0.1:9/product.v1.ConversationService/CreateConversation",
                    400,
                    "Bad Request",
                    None,  # type: ignore[arg-type]
                    io.BytesIO(body),
                )

        with tempfile.TemporaryDirectory() as td, mock.patch("urllib.request.build_opener", return_value=_ErrOpener()):
            mc = audit.check_live_models(PLUGIN_ROOT, data_dir=Path(td), ls_address="127.0.0.1:9", csrf_token="tok")

        self.assertTrue(mc["reachable"])
        self.assertEqual(mc["staleModels"], [])
        self.assertEqual(mc["staleRegistry"], [])
        self.assertEqual(mc["status"], "WARN")
        self.assertIn("gemini-helium-tiered-high", mc["availableModels"])
        self.assertNotIn("gemini-helium-tiered-high", mc["missingFromRegistry"])
        for field in ("availableModels", "missingFromRegistry"):
            for item in mc[field]:
                self.assertNotIn("error ID", item)

    def test_sp_update_guard_state_pruning_and_readonly_portfolio(self) -> None:
        import time

        audit = _load_script("sp_harness_audit_s4", "_sp_harness_audit.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugin"
            (pr / "config").mkdir(parents=True)
            (pr / "rules").mkdir(parents=True)
            (pr / "skills" / "demo").mkdir(parents=True)
            (pr / "benchmarks").mkdir(parents=True)
            (pr / "plugin.json").write_text(json.dumps({"name": "spec-pipeline", "version": "5.3.0"}), encoding="utf-8")
            (pr / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            (pr / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\ndescription: Short\n---\nBody\n", encoding="utf-8")
            (pr / "benchmarks" / "compare_sessions.py").write_text(
                (PLUGIN_ROOT / "benchmarks" / "compare_sessions.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            empty_brain = root / "empty-brain"
            empty_brain.mkdir()

            dd = root / "sp-data"
            guard_dir = dd / "guard"
            guard_dir.mkdir(parents=True)
            now = time.time()
            old_ts = now - (40 * 86400)
            fresh_ts = now - (2 * 86400)
            unrelated_ts = now - (45 * 86400)

            old_files = [
                dd / "guard-state-old.json",
                dd / "guard-state-old.lock",
                guard_dir / "conv-old.json",
                guard_dir / "conv-old.lock",
            ]
            for p in old_files:
                p.write_text("{}", encoding="utf-8")
                os.utime(p, (old_ts, old_ts))

            fresh_files = [
                dd / "guard-state-fresh.json",
                guard_dir / "conv-fresh.json",
            ]
            for p in fresh_files:
                p.write_text("{}", encoding="utf-8")
                os.utime(p, (fresh_ts, fresh_ts))

            unrelated = dd / "last-update.json"
            unrelated.write_text('{"lastCheckedDate": "2026-11-01"}', encoding="utf-8")
            os.utime(unrelated, (unrelated_ts, unrelated_ts))

            p_prune = run_script(
                "sp-update.py",
                ["--mode", "audit", "--plugin-root", str(pr), "--brain-dir", str(empty_brain), "--data-dir", str(dd), "--json"],
                env={"ANTIGRAVITY_LS_ADDRESS": ""},
            )
            self.assertEqual(p_prune.returncode, 0, p_prune.stdout + p_prune.stderr)
            pruned = json.loads(p_prune.stdout)["prunedGuardStates"]
            self.assertEqual(pruned["deletedCount"], 4)
            self.assertEqual(pruned["keptCount"], 2)
            for p in old_files:
                self.assertFalse(p.exists(), f"Expected old state deleted: {p}")
            for p in fresh_files:
                self.assertTrue(p.exists(), f"Expected fresh state kept: {p}")
            self.assertTrue(unrelated.exists(), "Unrelated last-update.json must not be pruned")

            # SEC-001: never prune inside plugin root
            (pr / "guard-state-inside.json").write_text("{}", encoding="utf-8")
            os.utime(pr / "guard-state-inside.json", (old_ts, old_ts))
            refused = audit.prune_stale_guard_states(pr, pr)
            self.assertEqual(refused["deletedCount"], 0)
            self.assertTrue(refused["skipped"])
            self.assertTrue((pr / "guard-state-inside.json").exists())

            # Read-only --portfolio across local repos
            repos_root = root / "repos"
            alpha = repos_root / "repo-alpha"
            (alpha / "docs").mkdir(parents=True)
            (alpha / "AGENTS.md").write_text(
                "# Alpha\n- **Project-Code:** `ALPHA`\n- **Tracker-Deploy:** `manual-staging-prod`\n"
                "- **Gate-Fast:** `pytest -q`\n- **Gate-Full:** `pytest`\n",
                encoding="utf-8",
            )
            (alpha / "docs" / "PLAN.md").write_text(
                "# Plan\n## Stage-1 [x] Done\n- a.py\n## Stage-2 [ ] Next\n- b.py\n",
                encoding="utf-8",
            )
            beta = repos_root / "repo-beta"
            beta.mkdir(parents=True)
            (beta / "AGENTS.md").write_text(
                "# Beta\n- **Project-Code:** bad-code\n- **Tracker-Deploy:** standard\n",
                encoding="utf-8",
            )

            def _snapshot(base: Path) -> dict[str, bytes]:
                return {
                    fp.relative_to(base).as_posix(): fp.read_bytes()
                    for fp in sorted(base.rglob("*"))
                    if fp.is_file()
                }

            before = _snapshot(repos_root)
            p_port_json = run_script("sp-update.py", ["--portfolio", "--portfolio-roots", str(repos_root), "--json"])
            self.assertEqual(p_port_json.returncode, 0, p_port_json.stdout + p_port_json.stderr)
            port = json.loads(p_port_json.stdout)["portfolio"]
            self.assertEqual(port["repoCount"], 2)
            by_name = {r["name"]: r for r in port["repos"]}
            r_alpha = by_name["repo-alpha"]
            self.assertEqual(r_alpha["projectCode"], "ALPHA")
            self.assertEqual(r_alpha["projectCodeError"], "")
            self.assertEqual(r_alpha["trackerDeploy"], "manual-staging-prod")
            self.assertEqual(r_alpha["gates"]["fast"], ["pytest -q"])
            self.assertEqual(r_alpha["gates"]["full"], ["pytest"])
            self.assertEqual(
                r_alpha["plan"],
                {"exists": True, "path": "docs/PLAN.md", "done": 1, "pending": 1, "total": 2, "status": "in-progress"},
            )
            r_beta = by_name["repo-beta"]
            self.assertEqual(r_beta["projectCode"], "")
            self.assertTrue(r_beta["projectCodeError"])
            self.assertEqual(r_beta["trackerDeploy"], "standard")
            self.assertEqual(r_beta["plan"]["status"], "none")

            p_port_md = run_script("sp-update.py", ["--portfolio", "--portfolio-roots", str(repos_root)])
            self.assertEqual(p_port_md.returncode, 0, p_port_md.stdout + p_port_md.stderr)
            self.assertIn("## Portfolio Status", p_port_md.stdout)
            self.assertIn("ALPHA", p_port_md.stdout)
            self.assertIn("manual-staging-prod", p_port_md.stdout)
            self.assertIn("1/2", p_port_md.stdout)
            self.assertIn("bad-code", p_port_md.stdout)

            self.assertEqual(_snapshot(repos_root), before)

    def test_radar_plugin_version_refresh_without_touching_bundled(self) -> None:
        radar = _load_script("sp_radar_ver", "_sp_radar.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugin"
            (pr / "config").mkdir(parents=True)
            (pr / "plugin.json").write_text(json.dumps({"name": "spec-pipeline", "version": "5.2.0"}), encoding="utf-8")
            bundled_path = pr / "config" / "last-update.json"
            bundled_raw = json.dumps({"lastCheckedDate": "2026-12-20", "pluginVersion": "5.0.0"})
            bundled_path.write_text(bundled_raw, encoding="utf-8")
            (pr / "config" / "update-sources.json").write_text(json.dumps({"sources": []}), encoding="utf-8")
            dd = root / "sp-data"
            dd.mkdir()
            (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": "2026-12-25", "pluginVersion": "5.0.0"}), encoding="utf-8")

            self.assertEqual(radar.resolve_plugin_version(pr), "5.2.0")
            st, _ = radar.load_update_state(pr, data_dir=dd)
            self.assertEqual(st["pluginVersion"], "5.2.0")

            proc = run_script("sp-update.py", ["--mode", "radar", "--plugin-root", str(pr), "--data-dir", str(dd), "--mark-checked"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            saved = json.loads((dd / "last-update.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["pluginVersion"], "5.2.0")
            self.assertEqual(bundled_path.read_text(encoding="utf-8"), bundled_raw)

    def test_radar_sidecar_schema_and_readonly_permissions(self) -> None:
        sidecar_path = PLUGIN_ROOT / "sidecars" / "sp-radar" / "sidecar.json"
        self.assertTrue(sidecar_path.is_file(), "sidecars/sp-radar/sidecar.json missing")
        raw = sidecar_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(data.get("builtin"), "schedule")
        self.assertEqual(data.get("restart_policy"), "always")
        cfg = data.get("config") or {}
        self.assertEqual(cfg.get("cron"), "0 9 * * 1")
        cmd_tokens = cfg.get("command") or []
        cmd_str = " ".join(cmd_tokens) if isinstance(cmd_tokens, list) else str(cmd_tokens)
        self.assertIn("sp-update.py", cmd_str)
        self.assertIn("--fetch", cmd_tokens)
        self.assertIn("--mode radar --fetch", cmd_str)
        self.assertIn("--out-file ${PLUGIN_DATA}/radar-latest.md", cmd_str)
        self.assertNotIn("~/.gemini/config/plugins/spec-pipeline", raw)
        perms = data.get("agent_permissions") or []
        self.assertEqual(perms, [])
        for p in perms:
            p_str = str(p)
            self.assertNotIn("write_file(", p_str)
            self.assertNotIn("edit_file(", p_str)
            self.assertNotIn("command(", p_str)

    def test_refactor_characterization_model_limits_plugin_meta_and_radar_items(self) -> None:
        handoff = _load_script("sp_handoff_char", "sp-handoff.py")
        audit = _load_script("sp_audit_char", "_sp_harness_audit.py")
        hooks = _load_script("sp_hooks_char", "_sp_session_hooks.py")
        radar = _load_script("sp_radar_char", "_sp_radar.py")

        # F-05: HandoffError contract on malformed/non-dict limits.models in $PLUGIN_DATA
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugin_root = root / "plugins" / "spec-pipeline"
            (plugin_root / "config").mkdir(parents=True)
            (plugin_root / "config" / "guard-policy.json").write_text(
                json.dumps({
                    "limits": {
                        "models": {"handoff": "Orchestrator (Neon)"},
                        "modelRegistry": {
                            "validDisplayNames": ["Orchestrator (Neon)"],
                            "handoffSlugMap": {"Orchestrator (Neon)": "orchestrator-neon"},
                        },
                    }
                }),
                encoding="utf-8",
            )
            self.assertEqual(handoff.resolve_handoff_model(plugin_root), "orchestrator-neon")
            for label, payload in (
                ("bad_json", "{not-json"),
                ("non_dict_limits", json.dumps({"limits": []})),
                ("non_dict_models", json.dumps({"limits": {"models": "bad"}})),
            ):
                dd = root / label
                dd.mkdir()
                (dd / "guard-policy.json").write_text(payload, encoding="utf-8")
                with self.assertRaises(handoff.HandoffError, msg=label) as ctx:
                    handoff.resolve_handoff_model(plugin_root, data_dir=dd)
                self.assertIn("limits.models", str(ctx.exception), label)

            # F-06: sibling plugin metadata (valid name+disabled, missing plugin.json fallback, invalid JSON skip)
            ws = root / "ws"
            ws.mkdir()
            def _mk_plugin(dirname: str, pj: str | None, skill_count: int = 8, with_mcp: bool = True) -> None:
                pdir = root / "plugins" / dirname
                for i in range(skill_count):
                    sd = pdir / "skills" / f"s{i}"
                    sd.mkdir(parents=True)
                    (sd / "SKILL.md").write_text("---\ndescription: x\n---\n", encoding="utf-8")
                if with_mcp:
                    (pdir / "mcp_config.json").write_text('{"mcpServers":{}}', encoding="utf-8")
                if pj is not None:
                    (pdir / "plugin.json").write_text(pj, encoding="utf-8")

            _mk_plugin("alpha-dir", json.dumps({"name": "Alpha", "disabled": True}))
            _mk_plugin("beta-dir", None)
            _mk_plugin("gamma-bad", "{broken")

            heavy = audit.detect_unused_heavy_plugins(ws, plugin_root, threshold=8)
            self.assertEqual([h["plugin"] for h in heavy], ["beta-dir"])
            self.assertEqual(heavy[0]["name"], "beta-dir")

            mcp_plugins = hooks._scan_installed_mcp_plugins(plugin_root.parent)
            self.assertEqual(
                mcp_plugins,
                [
                    {"dir": "alpha-dir", "name": "Alpha", "disabled": True},
                    {"dir": "beta-dir", "name": "beta-dir", "disabled": False},
                ],
            )

        # F-07: RSS and Atom parsers emit identical item dict schema
        rss = (
            "<rss><channel><item><title>R</title><link>https://example.com/r</link>"
            "<pubDate>Mon, 28 Dec 2026 10:00:00 GMT</pubDate><description>Hello</description>"
            "<category>ai</category></item></channel></rss>"
        )
        atom = (
            '<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>A</title>'
            '<link href="https://example.com/a" rel="alternate"/>'
            '<updated>2026-12-28T10:00:00Z</updated><summary>World</summary>'
            '<category term="dev"/></entry></feed>'
        )
        r_item = radar._parse_rss(rss)[0]
        a_item = radar._parse_atom(atom)[0]
        self.assertEqual(set(r_item.keys()), {"title", "url", "date", "summary", "_matchText"})
        self.assertEqual(set(a_item.keys()), {"title", "url", "date", "summary", "_matchText"})
        self.assertEqual(r_item["date"], "2026-12-28")
        self.assertEqual(a_item["date"], "2026-12-28")
        self.assertEqual(r_item["_matchText"], "R Hello ai")
        self.assertEqual(a_item["_matchText"], "A World dev")

    def test_local_deploy_drift_rejects_pair_symlink_and_dir_traversal(self) -> None:
        radar = _load_script("sp_radar_sec", "_sp_radar.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            outside = root / "outside"
            repo.mkdir()
            outside.mkdir()
            (outside / "secret.txt").write_text("ext", encoding="utf-8")
            (repo / "real.txt").write_text("same", encoding="utf-8")
            dst = root / "dst.txt"
            dst.write_text("same", encoding="utf-8")

            # Symlink relative src inside repo pointing to real.txt must be flagged DRIFT
            link = repo / "link.txt"
            link.symlink_to(repo / "real.txt")
            (repo / "AGENTS.md").write_text(f"- **Local-Deploy:** `./deploy.sh` -> `link.txt:{dst}`\n", encoding="utf-8")
            res_sym = radar.detect_local_deploy_drift(repo)
            self.assertEqual(res_sym["status"], "DRIFT", res_sym)
            self.assertEqual(res_sym["driftedFiles"], ["link.txt"])

            # Relative dir traversal outside repo root must be rejected as DRIFT
            (repo / "AGENTS.md").write_text("- **Local-Deploy:** `./deploy.sh` -> `../outside`\n", encoding="utf-8")
            res_trav = radar.detect_local_deploy_drift(repo)
            self.assertEqual(res_trav["status"], "DRIFT", res_trav)
            self.assertEqual(res_trav["driftedFiles"], ["../outside"])


if __name__ == "__main__":
    unittest.main()
