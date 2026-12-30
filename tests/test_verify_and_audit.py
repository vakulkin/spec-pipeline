#!/usr/bin/env python3
"""Domain regression tests split from tests/test_scripts.py (Stage-5)."""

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


class TestSpVerify(unittest.TestCase):
    def test_bracket_repo_path_and_agents_frontmatter_and_support_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo[1]"
            (repo / "docs").mkdir(parents=True)
            (repo / "support").mkdir(parents=True)
            (repo / "AGENTS.md").write_text("---\ntitle: bad\n---\n# Agents\n", encoding="utf-8")
            (repo / "docs" / "SPEC.md").write_text("# Spec\nTBD\n", encoding="utf-8")
            (repo / "support" / "app.js").write_text("debugger;\n", encoding="utf-8")

            proc = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("AGENTS.md", proc.stdout)
            self.assertIn("frontmatter", proc.stdout.lower())
            self.assertIn("docs/SPEC.md", proc.stdout)
            self.assertIn("support/app.js:1", proc.stdout)

    def test_diff_plus_plus_hijack_and_fence_tables(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "gitrepo"
            (repo / "src").mkdir(parents=True)
            (repo / "docs").mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
            (repo / "src" / "a.js").write_text("let count = 0;\n", encoding="utf-8")
            (repo / "docs" / "SPEC.md").write_text(
                "# Spec\n\n"
                "| A | B |\n|---|---|\n| ``x | y`` | 1 |\n"
                "```txt\ncode\n```\n"
                "| C | D | E |\n|---|---|---|\n| 1 | 2 | 3 |\n\n"
                "- **`BR-001` — Rule mentioning RETIRED status.** **Acceptance:** passes.\n"
                "```inline``` text\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            (repo / "src" / "a.js").write_text("let count = 0;\n++ count;\ndebugger;\n", encoding="utf-8")
            proc = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("src/a.js:3 debug dump", proc.stdout)
            self.assertNotIn("table pipe mismatch", proc.stdout)

    def test_full_scan_catches_committed_debugger_on_clean_git_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "cleanrepo"
            (repo / "src").mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
            (repo / "src" / "bad.ts").write_text("export const x = 1;\ndebugger;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "commit bad"], check=True)

            diff_p = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(diff_p.returncode, 0, diff_p.stdout)
            full_p = run_script("sp-verify.py", [str(repo), "--full-scan"])
            self.assertNotEqual(full_p.returncode, 0)
            self.assertIn("full-scan (1 prod files)", full_p.stdout)
            self.assertIn("src/bad.ts:2 debug dump", full_p.stdout)

    def test_project_code_ssot_parser_and_sp_verify(self) -> None:
        common = _load_script("sp_common_project_code", "_sp_common.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agents = root / "AGENTS.md"
            # Missing file -> ("", None)
            self.assertEqual(common.parse_project_code(agents), ("", None))
            # Absent Project-Code -> ("", None)
            agents.write_text("# Agents\n- **Tracker-Deploy:** `standard`\n", encoding="utf-8")
            self.assertEqual(common.parse_project_code(agents), ("", None))
            # Fenced code block ignored
            agents.write_text("# Agents\n```md\nProject-Code: bad-code\n```\n", encoding="utf-8")
            self.assertEqual(common.parse_project_code(agents), ("", None))

            # Valid forms
            for content, expected in (
                ("# Agents\nProject-Code: SP\n", "SP"),
                ("# Agents\n- **Project-Code:** `PMOTK`\n", "PMOTK"),
                ("# Agents\n- **Project-Code**: `AGYG`\n", "AGYG"),
                ("# Agents\nProject-Code: A1234567\n", "A1234567"),
            ):
                with self.subTest(valid=expected):
                    agents.write_text(content, encoding="utf-8")
                    self.assertEqual(common.parse_project_code(agents), (expected, None))

            # Invalid forms
            for bad in ("bad-code", "sp", "SP 1", "1ABC", "ABCDEFGHI", "A", ""):
                with self.subTest(invalid=bad):
                    agents.write_text(f"# Agents\nProject-Code: {bad}\n", encoding="utf-8")
                    code, err = common.parse_project_code(agents)
                    self.assertEqual(code, "")
                    self.assertIsNotNone(err)
                    self.assertIn("Project-Code", err or "")

            # sp-verify fails on invalid Project-Code and passes on valid Project-Code
            agents.write_text("# Agents\nProject-Code: bad-code\n", encoding="utf-8")
            bad_proc = run_script("sp-verify.py", [str(root), "--strict-budgets"])
            self.assertNotEqual(bad_proc.returncode, 0, bad_proc.stdout + bad_proc.stderr)
            self.assertIn("ERR:", bad_proc.stdout)
            self.assertIn("Project-Code", bad_proc.stdout)

            agents.write_text("# Agents\nProject-Code: SP\n", encoding="utf-8")
            ok_proc = run_script("sp-verify.py", [str(root), "--strict-budgets"])
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertIn("sp-verify: PASS", ok_proc.stdout)

        # Static SSoT check: only scripts/_sp_common.py defines Project-Code regex/parsing
        def_files = [
            p.name
            for p in sorted(SCRIPTS_DIR.glob("*.py"))
            if re.search(r"PROJECT_CODE(?:_LINE)?_RE|re\.compile\([^)]*Project-Code", p.read_text(encoding="utf-8"))
        ]
        self.assertEqual(def_files, ["_sp_common.py"])

    def test_tracker_meta_and_github_remote_ssot(self) -> None:
        common = _load_script("sp_common_tracker_ssot", "_sp_common.py")
        self.assertEqual(common.parse_tracker_meta([]), ("", ""))
        self.assertEqual(
            common.parse_tracker_meta([
                "# Agents",
                "```md",
                "Tracker-Repo: ignored/repo",
                "Tracker-Deploy: ignored",
                "```",
            ]),
            ("", ""),
        )
        self.assertEqual(
            common.parse_tracker_meta(["- **Tracker-Repo:** `acme/demo`"]),
            ("acme/demo", ""),
        )
        self.assertEqual(
            common.parse_tracker_meta(["- **Tracker-Deploy:** `manual-staging-prod`"]),
            ("", "manual-staging-prod"),
        )
        self.assertEqual(
            common.parse_tracker_meta([
                "Tracker-Repo: acme/one",
                "Tracker-Repo: acme/two",
                "Tracker-Deploy: standard",
            ]),
            ("acme/one", "standard"),
        )
        for url, expected in (
            ("git@github.com:acme/demo.git", "acme/demo"),
            ("ssh://git@github.com/acme/demo.git", "acme/demo"),
            ("https://github.com/acme/demo.git", "acme/demo"),
            ("https://user@github.com/acme/demo/", "acme/demo"),
            ("https://gitlab.com/acme/demo.git", ""),
            ("not-a-url", ""),
        ):
            with self.subTest(url=url):
                self.assertEqual(common.parse_github_remote(url), expected)

    def test_check_tracker_plan_header_accepts_plain_and_linked_task_ids(self) -> None:
        verify = _load_script("sp_verify_tracker_header", "sp-verify.py")
        agents = [(1, "- **Tracker-Repo:** `acme/demo`")]
        for header in (
            "Task: #8",
            "Task: `#8`",
            "Task: [#8](https://github.com/acme/demo/issues/8)",
            "- **Task:** [#8](https://github.com/acme/demo/issues/8)",
        ):
            with self.subTest(header=header):
                self.assertIsNone(verify.check_tracker_plan_header(agents, [(1, header)]))
        for bad in ("No task header here", "Task: [#8]", "Task: [#8]()"):
            with self.subTest(bad=bad):
                self.assertIsNotNone(verify.check_tracker_plan_header(agents, [(1, bad)]))


class TestSpAuditPrep(unittest.TestCase):
    def test_outline_extracts_spec_invariants_monolith_symbols_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "spec.html").write_text(
                '<html><script>window.SPEC_DOC = {\n'
                '  sqlAndCode: {\n'
                '    ddlSchema: { title: "DDL", code: "" },\n'
                '  },\n'
                '  sections: [{\n'
                '    id: "sec-1-1",\n'
                '    title: "Architecture",\n'
                '    items: [{ blocks: [{ type: "contractsBar", items: [\n'
                '      { id: "API-002", label: "Use shallowRef for RPC snapshots" },\n'
                '      { id: "BR-19", label: "Binary pagination clamp" }\n'
                '    ]}]}]\n'
                '  }]\n'
                '};</script></html>\n',
                encoding="utf-8",
            )
            big_lines = ["export function createRpc() {"] + ["  // filler"] * 120 + [
                "  async copyFormattedStrings(req: unknown) {",
                "    return req;",
                "  }",
                "}",
            ]
            (repo / "src" / "big.ts").write_text("\n".join(big_lines) + "\n", encoding="utf-8")

            proc = run_script("sp-audit-prep.py", ["outline", str(repo), "--monolith-loc", "100", "--json"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertIn("AGENTS.md", data["manifest"]["present"])
            self.assertIn("docs/DECISIONS.md", data["manifest"]["absent"])
            inv_ids = [i["id"] for i in data["spec"]["invariants"]]
            self.assertIn("API-002", inv_ids)
            self.assertIn("BR-19", inv_ids)
            self.assertEqual([cb["key"] for cb in data["spec"]["codeBlocks"]], ["ddlSchema"])
            self.assertEqual(len(data["monoliths"]), 1)
            syms = [s["symbol"] for s in data["monoliths"][0]["symbols"]]
            self.assertIn("createRpc", syms)
            self.assertIn("copyFormattedStrings", syms)

    def test_crosscut_detects_swallowed_catch_void_shallow_ref_limits_css_and_sec(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "main.css").write_text(
                ":root { --brand-used: #000; --brand-dead: #fff; }\n"
                ".card { color: var(--brand-used); }\n",
                encoding="utf-8",
            )
            (repo / "src" / "Screen.vue").write_text(
                '<script setup lang="ts">\n'
                "const rows = ref<KeywordRow[]>([]);\n"
                "const MAX_TAG_NAME_LEN = 120;\n"
                "// Phase 1.6 Q04 legacy note\n"
                "async function load() {\n"
                "  try { await apiRpc.getTableSnapshot('keywords', { pageSize: 1000 }); } catch {\n"
                "    // keep stale flag\n"
                "  }\n"
                "  void appStore.setDensity('normal');\n"
                "}\n"
                "</script>\n"
                '<template><div style="color: var(--brand-used)" v-html="x" /></template>\n',
                encoding="utf-8",
            )
            (repo / "src" / "Other.ts").write_text(
                "const MAX_TAG_NAME_LEN = 120;\nexport const q = { pageSize: 500 };\n"
                "const a = items.slice(0, 50); setTimeout(tick, 300); Comlink.proxy(cb); ipcRenderer.invoke('x');\n"
                "const b = items.slice(0, 50); setTimeout(tock, 300); const PAGE_SIZE = 25;\n",
                encoding="utf-8",
            )
            (repo / "src" / "legacy.php").write_text("<?php\n$data = unserialize($raw);\n", encoding="utf-8")
            (repo / "src" / "Clean.tsx").write_text(
                "useEffect(() => {\n"
                "  window.addEventListener('resize', onResize);\n"
                "  return () => {};\n"
                "});\n",
                encoding="utf-8",
            )
            (repo / "src" / "Leaky.ts").write_text(
                "window.addEventListener('resize', onResize);\n",
                encoding="utf-8",
            )

            proc = run_script("sp-audit-prep.py", ["crosscut", str(repo), "--lens", "all", "--no-external", "--json"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            hits = payload["hits"]
            self.assertEqual(payload["externalScanners"], [])
            self.assertTrue(any(h["file"] == "src/Screen.vue" for h in hits["rpc_ipc_calls"]))
            self.assertTrue(any(h["file"] == "src/Screen.vue" for h in hits["swallowed_catch"]))
            self.assertTrue(any("setDensity" in h["snippet"] for h in hits["unawaited_void"]))
            self.assertNotIn("shallow_ref_candidates", hits)
            self.assertEqual(
                set(hits),
                {"rpc_ipc_calls", "swallowed_catch", "unawaited_void", "magic_limits", "legacy_echoes", "sec_surfaces", "perf_leak_candidates"},
            )
            self.assertNotIn("unused_css_tokens", hits)
            kinds = {h["kind"] for h in hits["magic_limits"]}
            self.assertEqual(kinds, {"MAX_TAG_NAME_LEN=120"}, "only duplicated MAX_*/*_LIMIT constants are reported")
            self.assertFalse(any("Comlink" in h["snippet"] or "ipcRenderer" in h["snippet"] for h in hits["rpc_ipc_calls"]))
            self.assertFalse(any("raw <svg>" in h["snippet"] for h in hits["sec_surfaces"]))
            self.assertTrue(any("Phase 1.6" in h["snippet"] for h in hits["legacy_echoes"]))
            self.assertTrue(any("v-html" in h["snippet"] for h in hits["sec_surfaces"]))
            self.assertTrue(
                any(h["file"] == "src/legacy.php" and "unserialize($raw)" in h["snippet"] for h in hits["sec_surfaces"])
            )
            leak_files = {h["file"] for h in hits["perf_leak_candidates"]}
            self.assertNotIn("src/Clean.tsx", leak_files)
            self.assertIn("src/Leaky.ts", leak_files)

            scoped_proc = run_script(
                "sp-audit-prep.py",
                ["crosscut", str(repo), "--lens", "all", "--no-external", "--json", "--files", "src/main.css"],
            )
            self.assertEqual(scoped_proc.returncode, 0, scoped_proc.stderr)
            self.assertEqual(json.loads(scoped_proc.stdout)["scannedFiles"], 1)

            ext_proc = run_script(
                "sp-audit-prep.py",
                ["crosscut", str(repo), "--lens", "all", "--json"],
                env={"PATH": "/nonexistent-bin-dir"},
            )
            self.assertEqual(ext_proc.returncode, 0, ext_proc.stderr)
            ext_res = json.loads(ext_proc.stdout)["externalScanners"]
            self.assertEqual({r["tool"] for r in ext_res}, {"jscpd", "gitleaks", "semgrep", "sg"})
            self.assertTrue(all(r["status"] == "SKIPPED" for r in ext_res))

    def test_anchors_dedup_dead_code_safety_and_semgrep_prioritization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text('# @spec BR-001\nx = "// @spec FAKE-1"\n', encoding="utf-8")
            (repo / "index.html").write_text('<!-- @spec BR-001-->\n<div data-spec="BR-001"></div>\n', encoding="utf-8")
            anc = run_script("sp-audit-prep.py", ["anchors", str(repo), "--json"])
            self.assertEqual(anc.returncode, 0)
            payload = json.loads(anc.stdout)
            self.assertIn("BR-001", payload["anchors"])
            self.assertNotIn("FAKE-1", payload["anchors"])
            self.assertNotIn("BR-001--", payload["anchors"])

            (repo / "package.json").write_text("[]", encoding="utf-8")
            (repo / "tsconfig.json").write_text(
                json.dumps({"files": [], "references": [{"path": "./tsconfig.app.json"}]}),
                encoding="utf-8",
            )
            dc = run_script("sp-audit-prep.py", ["dead-code", str(repo), "--json"])
            self.assertEqual(dc.returncode, 0)
            self.assertNotEqual(json.loads(dc.stdout).get("status"), "PASS")

            raw_sg = [
                {"check_id": "r.info", "path": str(repo / "a.ts"), "start": {"line": i}, "extra": {"severity": "INFO", "message": "info"}}
                for i in range(1, 46)
            ] + [
                {"check_id": "r.err", "path": str(repo / "a.ts"), "start": {"line": 99}, "extra": {"severity": "ERROR", "message": "eval"}},
                {"check_id": "r.warn", "path": str(repo / "a.ts"), "start": {"line": 50}, "extra": {"severity": "WARNING", "message": "catch"}},
            ]
            top, counts = parse_semgrep_results(raw_sg, repo, repo)
            self.assertEqual(counts, {"ERROR": 1, "WARNING": 1, "INFO": 45})
            self.assertEqual(len(top), 40)
            self.assertEqual([top[0]["severity"], top[1]["severity"]], ["ERROR", "WARNING"])


class HardeningTests(unittest.TestCase):
    def test_target_block_shapes(self) -> None:
        compact = "- **Target files & Spec/ADR IDs:** src/a.ts\n- **Verticals:** DOM\n- **Gate:** verify src/unrelated.ts"
        self.assertEqual(waves.count_stage_files(compact), ["src/a.ts"])
        plain = "Target files:\n- src/a.ts\n- src/b.ts\nNotes: see src/other.ts"
        self.assertEqual(waves.count_stage_files(plain), ["src/a.ts", "src/b.ts"])
        tests_only = "Target files:\n- tests/unit/a.test.ts\n\nProse mentions src/prod.ts."
        self.assertEqual(waves.count_stage_files(tests_only), [])
        long_body = "## Stage-1 [ ] X\n" + "word " * 800
        with tempfile.TemporaryDirectory() as td:
            plan = Path(td) / "PLAN.md"
            plan.write_text(long_body, encoding="utf-8")
            self.assertIn("[TRUNCATED: stage body > 3500 chars]", waves.parse_plan_stages(plan)[0]["body"])

    def test_inspect_git_state_dirty_paths_and_wip_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            (repo / "docs" / "PLAN.md").write_text(PLAN_ONE + "tweak\n", encoding="utf-8")
            (repo / "docs" / "new dir").mkdir()
            info = waves.inspect_git_state(repo)
            self.assertEqual(info["dirtyPaths"], ["docs/PLAN.md"])
            self.assertTrue(waves.git_head_sha(repo))
            self.assertEqual(waves.unrelated_dirty_paths(info, "./docs/PLAN.md"), [])
            (repo / ".hidden.ts").write_text("x\n", encoding="utf-8")
            info = waves.inspect_git_state(repo)
            self.assertEqual(waves.unrelated_dirty_paths(info, "docs/PLAN.md"), [".hidden.ts"])
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(waves.git_head_sha(Path(td)), "")

    def test_context_pack_new_file_guard_and_stop_tokens(self) -> None:
        from _sp_context import build_context_pack, extract_keywords

        self.assertEqual(extract_keywords("`true` `config` `error` `useWidgetState`"), ["useWidgetState"])
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "mod.ts").write_text("export function useWidgetState() {}\n", encoding="utf-8")
            pack = build_context_pack(repo, "Create `src/new_mod.ts`, edit `src/mod.ts`, use `useWidgetState`.")
            self.assertIn("`src/new_mod.ts` (new file to create)", pack)
            self.assertNotIn("src/new_mod.ts`: 0 hits", pack)
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ]", "body": "Create `src/new_mod.ts`, edit `src/mod.ts`, use `useWidgetState`."}
            prompt = waves.build_stage_prompt(stage, repo, "docs/PLAN.md", [], [])
            self.assertIn("new file to create", prompt)
            self.assertNotIn("## Repo Map", prompt)

    def test_context_pack_batches_rg_calls(self) -> None:
        import shutil

        from _sp_context import build_context_pack

        if not shutil.which("rg"):
            self.skipTest("rg not installed")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "m.ts").write_text("export function alphaThing() {}\nexport function betaThing() {}\nconst gammaThing = 1;\n", encoding="utf-8")
            real_run = subprocess.run
            rg_calls: list[list[str]] = []

            def spy(argv, *a, **k):
                if argv and argv[0] == "rg" and "--files" not in argv:
                    rg_calls.append(list(argv))
                return real_run(argv, *a, **k)

            with mock.patch("_sp_context.subprocess.run", side_effect=spy):
                pack = build_context_pack(repo, "`alphaThing` `betaThing` `gammaThing` `deltaThing` `epsilonThing`")
            self.assertLessEqual(len(rg_calls), 2, rg_calls)
            self.assertIn("alphaThing", pack)
            self.assertIn("`deltaThing`: 0 hits", pack)
            self.assertIn("-i", rg_calls[-1])

    def test_resolve_ts_configs_jsonc(self) -> None:
        from _sp_common import resolve_ts_configs as _resolve_ts_configs

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "tsconfig.json").write_text(
                '{\n  // solution style\n  "files": [], /* none */\n  "url": "http://x.y/*not-a-comment*/",\n'
                '  "references": [\n    { "path": "./tsconfig.app.json" }, // app\n    { "path": "./tsconfig.node.json" },\n  ],\n}\n',
                encoding="utf-8",
            )
            (repo / "tsconfig.app.json").write_text("{}", encoding="utf-8")
            (repo / "tsconfig.node.json").write_text("{}", encoding="utf-8")
            self.assertEqual([p.name for p in _resolve_ts_configs(repo)], ["tsconfig.app.json", "tsconfig.node.json"])

    def test_scanners_target_repo_root_without_prefix(self) -> None:
        from _sp_audit_tools import _resolve_target, run_gitleaks, run_jscpd, run_semgrep

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "scripts").mkdir()
            (repo / "scripts" / "deploy.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(_resolve_target(repo, ""), repo)
            self.assertEqual(_resolve_target(repo, "missing/dir"), repo)
            self.assertEqual(_resolve_target(repo, "src"), (repo / "src").resolve())
            for tool in ("semgrep", "gitleaks", "jscpd"):
                _write_exe(repo / "node_modules" / ".bin" / tool, FAKE_SCANNER)
            log = repo / "fake.log"
            with mock.patch.dict(os.environ, {"SP_FAKE_LOG": str(log)}):
                run_semgrep(repo, "", PLUGIN_ROOT / "config" / "semgrep-rules.yml")
                run_gitleaks(repo, "")
                run_jscpd(repo, "")
            calls = {ln.split(" ", 1)[0]: json.loads(ln.split(" ", 1)[1]) for ln in log.read_text(encoding="utf-8").splitlines()}
            self.assertEqual(calls["semgrep"][-1], str(repo))
            self.assertEqual(calls["gitleaks"][calls["gitleaks"].index("dir") + 1], str(repo))
            self.assertIn("--config", calls["gitleaks"])
            self.assertEqual(calls["jscpd"][-1], str(repo))
            self.assertIn("vendor", calls["semgrep"])
            self.assertTrue(any("vendor" in a for a in calls["jscpd"]))

    def test_scoped_external_findings_are_filtered_before_truncation(self) -> None:
        from _sp_audit_tools import parse_semgrep_results

        raw = [{"check_id": "r.a", "path": f"src/f{i}.ts", "start": {"line": 1}, "extra": {"severity": "ERROR", "message": "m"}} for i in range(60)]
        raw.append({"check_id": "r.b", "path": "src/changed.ts", "start": {"line": 3}, "extra": {"severity": "INFO", "message": "m"}})
        with tempfile.TemporaryDirectory() as td:
            findings, counts = parse_semgrep_results(raw, Path(td), Path(td), {"src/changed.ts"})
        self.assertEqual([f["file"] for f in findings], ["src/changed.ts"])
        self.assertEqual(counts["ERROR"], 0)

    def test_safe_gate_env_and_chain_reject_meta_ansi_head_tail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            ok = waves.run_deterministic_gate(
                repo, PLUGIN_ROOT,
                ["FOO=1 python3 -c \"import os, sys; sys.exit(0 if os.environ['FOO'] == '1' else 4)\" && python3 -c 'print(1)'"],
            )
            self.assertTrue(ok["passed"], ok)
            for bad in ("echo a | cat", "echo a; echo b", "echo $(whoami)", "echo a > out.txt"):
                res = waves.run_deterministic_gate(repo, PLUGIN_ROOT, [bad])
                self.assertFalse(res["passed"], bad)
                self.assertEqual(res["results"][-1]["exitCode"], -2, bad)
                self.assertIn("metacharacter", res["errorTail"])
            self.assertFalse((repo / "out.txt").exists())
            ansi = waves.run_deterministic_gate(
                repo, PLUGIN_ROOT, ["python3 -c 'import sys; sys.stderr.write(chr(27) + \"[31mRED\" + chr(27) + \"[0m boom\"); sys.exit(1)'"]
            )
            self.assertIn("RED boom", ansi["errorTail"])
            self.assertNotIn("\x1b", ansi["errorTail"])
            long_err = waves.run_deterministic_gate(
                repo, PLUGIN_ROOT, ["python3 -c 'import sys; sys.stderr.write(\"ROOTCAUSE\" + \"x\" * 6000 + \"ENDLINE\"); sys.exit(1)'"]
            )
            self.assertIn("ROOTCAUSE", long_err["errorTail"])
            self.assertIn("ENDLINE", long_err["errorTail"])
            self.assertIn("(truncated)", long_err["errorTail"])
            self.assertLess(len(long_err["errorTail"]), 3100)
            missing = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["definitely-not-a-command-xyz"])
            self.assertEqual(missing["results"][-1]["exitCode"], 127)
        self.assertNotIn("shell=True", (SCRIPTS_DIR / "_sp_waves.py").read_text(encoding="utf-8"))
        runner_src = (SCRIPTS_DIR / "sp-wave-runner.py").read_text(encoding="utf-8")
        self.assertNotIn("log(final_sync_report)", runner_src)
        self.assertIn("finalSyncSummary", runner_src)

    def test_guard_blocks_shell_wrapped_git_and_reads_file_keys(self) -> None:
        guard = _load_script("sp_guard_under_test", "sp-guard.py")
        self.assertEqual(guard.detect_destructive_git('bash -c "git reset --hard"'), "git reset --hard")
        self.assertEqual(guard.detect_destructive_git("sh -c 'git clean -fd'"), "git clean -f")
        self.assertEqual(guard.detect_destructive_git("sudo zsh -lc 'git push --force origin main'"), "git push --force")
        self.assertIsNone(guard.detect_destructive_git("bash -c 'echo hello'"))
        self.assertIsNone(guard.detect_destructive_git("bash script.sh"))
        self.assertEqual(guard._target_key("edit_file", {"TargetFile": "a/b.py"}), "file:a/b.py")
        self.assertEqual(guard._target_key("write_file", {"path": "c.py"}), "file:c.py")
        self.assertEqual(guard._target_key("edit_file", {"Path": "d.py"}), "file:d.py")
        self.assertEqual(guard._target_key("read_file", {"Path": "./a/../a/b.py"}), "file:a/b.py")
        self.assertEqual(guard._target_key("read_file", {"AbsolutePath": "/x/y.py"}), "file:/x/y.py")
        self.assertEqual(guard._target_key("edit_file", {}), "file:<empty>")
        self.assertEqual(guard._extract_file_path({"file_path": "e.py"}), "e.py")

    def test_verify_checks_wave_plans_and_short_ids(self) -> None:
        verify = _load_script("sp_verify_under_test", "sp-verify.py")
        warn = verify.check_completed_plan([(1, "## Wave-1 [x] a"), (2, "## Move-2 `[x]` b")])
        self.assertIn("2 stage(s)", warn or "")
        self.assertIsNone(verify.check_completed_plan([(1, "## Wave-1 [x] a"), (2, "## Move-2 [ ] b")]))
        self.assertTrue(verify.SINGLE_ID_RE.search("see BR-12"))
        self.assertTrue(verify.SPEC_DEF_RE.match("- **BR-12**: rule"))
        self.assertTrue(verify.SPEC_DEF_RE.match("- **BR-001**: rule"))

    def test_runner_gate_failure_keeps_stage_unchecked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            (repo / "docs" / "PLAN.md").write_text(PLAN_ONE, encoding="utf-8")
            roles: list[str] = []
            report, _ = _run_runner(
                {"repo_root": str(repo), "gate_full": ["python3 -c 'import sys; sys.exit(3)'"], "auto_commit": "off", "run_final_sync": False},
                _make_agent(repo, [("src/a.ts", 3)], roles),
            )
            self.assertEqual(report["haltedReason"], "Stage-1_gate_failed")
            self.assertEqual(roles, ["Wave Stage-1", "Fix Stage-1"])
            plan_text = (repo / "docs" / "PLAN.md").read_text(encoding="utf-8")
            self.assertIn("## Stage-1 [ ] Build", plan_text)
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
            self.assertEqual(report["completed"], [])

    def test_runner_gate_pass_marks_commits_and_keeps_committed_files_in_scope(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            (repo / "docs" / "PLAN.md").write_text(PLAN_ONE + "Note: pre-existing plan edit\n", encoding="utf-8")
            start_sha = waves.git_head_sha(repo)
            roles: list[str] = []
            report, logs = _run_runner(
                {"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"]},
                _make_agent(repo, [("src/a.ts", 5)], roles),
            )
            self.assertIsNone(report["haltedReason"], report)
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertTrue(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
            self.assertEqual(report["commits"][0]["status"], "committed")
            self.assertNotEqual(waves.git_head_sha(repo), start_sha)
            self.assertIn("src/a.ts", waves.collect_changed_files(repo, [], base_sha=start_sha))
            self.assertNotIn("src/a.ts", waves.collect_changed_files(repo, []))
            self.assertEqual(waves.count_changed_lines(repo, start_sha, ["src/a.ts"]), 5)
            self.assertTrue(report["finalSyncSkipped"].startswith("tiny delta (1 files, 5 lines)"), report)
            self.assertFalse(report["finalSyncRan"])
            self.assertNotIn("Final Sync Audit", roles)
            self.assertTrue(any(ln.startswith("SKIP Final Sync") for ln in logs))

    def test_runner_unrelated_dirty_file_disables_wip_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            (repo / "stray.txt").write_text("unrelated\n", encoding="utf-8")
            report, logs = _run_runner(
                {"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"], "run_final_sync": False},
                _make_agent(repo, [("src/a.ts", 2)], []),
            )
            self.assertEqual(report["commits"][0]["status"], "skipped")
            self.assertIn("auto_commit=off", report["commits"][0]["reason"])
            self.assertTrue(any("Pre-existing dirty working tree detected" in ln for ln in logs))

    def test_runner_larger_delta_runs_scoped_final_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            start_sha = waves.git_head_sha(repo)
            roles: list[str] = []
            seen: dict = {}

            def fake_prescan(repo_root, plugin_root, changed_files=None, base_sha=""):
                seen.update(changed=list(changed_files or []), base=base_sha)
                return "prescan-ok"

            with mock.patch.object(waves, "run_final_prescan", side_effect=fake_prescan):
                report, logs = _run_runner(
                    {"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"]},
                    _make_agent(repo, [("src/a.ts", 60), ("src/b.ts", 60)], roles),
                )
            self.assertTrue(report["finalSyncRan"], report)
            self.assertIn("Final Sync Audit", roles)
            self.assertEqual(sorted(seen["changed"]), ["src/a.ts", "src/b.ts"])
            self.assertEqual(seen["base"], start_sha)
            self.assertTrue(any(ln.startswith("Final Sync complete (") for ln in logs))
            self.assertNotIn("audit ok", logs)

    def test_audit_prep_digest_and_scoped_crosscut(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "a.ts").write_text("export const a = 1;\n// @spec BR-001\n", encoding="utf-8")
            (repo / "src" / "b.ts").write_text("export const b = eval('1');\n", encoding="utf-8")
            for tool in ("semgrep", "gitleaks", "jscpd"):
                _write_exe(repo / "node_modules" / ".bin" / tool, FAKE_SCANNER)
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-audit-prep.py"), "digest", str(repo), "--lens", "all"],
                capture_output=True, text=True, timeout=90, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for section in ("=== verify", "=== dead-code", "=== outline", "=== crosscut", "=== anchors"):
                self.assertIn(section, proc.stdout)
            self.assertIn("BR-001", proc.stdout)
            self.assertLess(len(proc.stdout), 12000)
            scoped = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-audit-prep.py"), "crosscut", str(repo), "--lens", "all", "--files", "src/a.ts"],
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(scoped.returncode, 0, scoped.stderr)
            self.assertIn("files=1)", scoped.stdout)


class PolyglotParityTests(unittest.TestCase):
    def test_adr_def_re_accepts_one_to_three_digits(self) -> None:
        verify = _load_script("sp_verify_adr_re", "sp-verify.py")
        for row in ("| ADR-1 | Title |", "| ADR-001 | Title |"):
            self.assertIsNotNone(verify.ADR_DEF_RE.match(row), row)

    def test_run_dead_code_detects_php_vendor_bin_and_go_vet(self) -> None:
        import _sp_audit_tools as tools

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "composer.json").write_text("{}\n", encoding="utf-8")
            (repo / "go.mod").write_text("module example.com/x\n", encoding="utf-8")
            _write_exe(repo / "vendor" / "bin" / "phpstan", "raise SystemExit(0)\n")
            bindir = Path(td) / "bin"
            _write_exe(bindir / "go", "raise SystemExit(0)\n")
            (bindir / "python3").symlink_to(sys.executable)
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"PATH": str(bindir)}), contextlib.redirect_stdout(buf):
                rc = tools.run_dead_code(repo, True)
            self.assertEqual(rc, 0, buf.getvalue())
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "PASS")
            names = {c["tool"] for c in payload["checks"]}
            self.assertEqual(names, {"phpstan", "go-vet"})

    def test_experience_cards_removed_and_stack_agnostic(self) -> None:
        import _sp_common as common

        self.assertFalse((PLUGIN_ROOT / "experience").exists(), "experience/ dir must stay removed")
        self.assertFalse(hasattr(common, "match_experience_cards"))
        self.assertFalse(hasattr(common, "EXPERIENCE_CARD_ORDER"))
        self.assertFalse(hasattr(waves, "_stack_guardrails_block"))

    def test_shared_polyglot_helpers_live_in_common(self) -> None:
        import _sp_audit_tools as tools
        import _sp_common as common

        self.assertFalse(hasattr(tools, "_resolve_ts_configs"), "duplicate TS resolver must not return")
        self.assertFalse(hasattr(tools, "SANDBOX_WORKER_ERR_RE"))
        self.assertIs(tools.resolve_ts_configs, common.resolve_ts_configs)
        self.assertIs(tools.needs_phpstan_debug_retry, common.needs_phpstan_debug_retry)
        err = "stream_socket_server(): Operation not permitted"
        self.assertTrue(common.needs_phpstan_debug_retry(["vendor/bin/phpstan", "analyse"], err))
        self.assertFalse(common.needs_phpstan_debug_retry(["vendor/bin/phpstan", "--debug"], err))
        self.assertFalse(common.needs_phpstan_debug_retry(["vendor/bin/phpstan"], "Found 3 errors"))
        self.assertFalse(common.needs_phpstan_debug_retry(["ruff", "check"], err))

    def test_core_prompts_are_stack_agnostic(self) -> None:
        forbidden = (
            "en.ts", "ru.ts", "Comlink", "OPFS", "UI Lab", "Playwright", "Zod",
            "tabular-nums", "KeyboardEvent.code", "vue-tsc", "phpstan", "psalm", "ruff", "vulture", "knip", "node_modules",
            "vue-vite", "php-static", "sqlite-wasm-opfs", "macos-sandbox", "Stack Guardrails", "Experience Cards",
        )
        word_forbidden = ("vitest", "jest", "pytest", "vite", "vue", "react", "php", "wordpress", "wp-content")
        core = [PLUGIN_ROOT / "rules" / "AGENTS.md", PLUGIN_ROOT / "references" / "verticals.md", PLUGIN_ROOT / "references" / "briefing.md"]
        core += sorted((PLUGIN_ROOT / "agents").glob("*.md"))
        core += sorted((PLUGIN_ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(core), 12)
        for path in core:
            txt = path.read_text(encoding="utf-8")
            for needle in forbidden:
                self.assertNotIn(needle, txt, f"Stack-specific token {needle!r} in {path}")
            for word in word_forbidden:
                self.assertIsNone(
                    re.search(rf"\b{re.escape(word)}\b", txt, re.IGNORECASE),
                    f"Stack-specific word {word!r} in {path}",
                )


class Stage1AnalyzerTests(unittest.TestCase):
    def _dead_code(self, repo: Path, path_dir: Path) -> tuple[int, dict]:
        import _sp_audit_tools as tools

        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"PATH": str(path_dir)}), contextlib.redirect_stdout(buf):
            rc = tools.run_dead_code(repo, True)
        return rc, json.loads(buf.getvalue())

    def test_has_files_with_ext_checks_real_files(self) -> None:
        import _sp_common as common

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "tests").mkdir()
            (repo / "src" / "a.ts").write_text("x\n", encoding="utf-8")
            (repo / "tests" / "t.py").write_text("x\n", encoding="utf-8")
            self.assertFalse(common.has_files_with_ext(repo, (".py",)))
            self.assertTrue(common.has_files_with_ext(repo, (".ts", ".tsx")))
            self.assertTrue(common.has_files_with_ext(repo, (".py",), repo_files=["pkg/x.py"]))
            self.assertFalse(common.has_files_with_ext(repo, (".py",), repo_files=[]))

    def test_non_python_repo_with_ruff_on_path_never_false_green(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "scripts").mkdir()
            (repo / "src" / "app.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (repo / "scripts" / "build.sh").write_text("echo hi\n", encoding="utf-8")
            log = Path(td) / "ruff.log"
            bindir = _fake_bin_dir(td)
            _logging_exe(bindir / "ruff", log)
            rc, payload = self._dead_code(repo, bindir)
            self.assertEqual(rc, 0)
            self.assertEqual(payload["status"], "UNVERIFIED")
            self.assertEqual(payload["checks"], [])
            self.assertFalse(log.exists(), "ruff must not run on a repo without .py files")

            (repo / "src" / "mod.py").write_text("x = 1\n", encoding="utf-8")
            rc, payload = self._dead_code(repo, bindir)
            self.assertEqual(payload["status"], "PASS")
            self.assertEqual([c["tool"] for c in payload["checks"]], ["ruff-unused"])
            self.assertTrue(log.exists())

    def test_composer_collects_all_readonly_analyzers_and_skips_fixers(self) -> None:
        import _sp_audit_tools as tools

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            scripts = {
                "phpstan": "phpstan analyse src",
                "phpcs": ["phpcs --standard=PSR12 src"],
                "cs-fix": "phpcbf --standard=PSR12 src && phpcs src",
                "lint:fix": "phpcs --fix src",
                "cs-dry": "phpcs --fix --dry-run src",
                "test": "phpunit",
            }
            (repo / "composer.json").write_text(json.dumps({"scripts": scripts}), encoding="utf-8")
            log = Path(td) / "composer.log"
            bindir = _fake_bin_dir(td)
            _logging_exe(bindir / "composer", log)

            with mock.patch.dict(os.environ, {"PATH": str(bindir)}):
                names = [n for n, _ in tools._php_dead_code_cmds(repo)]
            self.assertEqual(names, ["composer:phpstan", "composer:phpcs", "composer:cs-dry"])

            only = {"phpstan": scripts["phpstan"], "phpcs": scripts["phpcs"], "cs-fix": scripts["cs-fix"]}
            (repo / "composer.json").write_text(json.dumps({"scripts": only}), encoding="utf-8")
            rc, payload = self._dead_code(repo, bindir)
            self.assertEqual(rc, 0, payload)
            self.assertEqual({c["tool"] for c in payload["checks"]}, {"composer:phpstan", "composer:phpcs"})
            calls = log.read_text(encoding="utf-8")
            self.assertIn("run-script phpstan", calls)
            self.assertIn("run-script phpcs", calls)
            self.assertNotIn("cs-fix", calls)

    def test_phpstan_sandbox_socket_error_retries_once_with_debug(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "composer.json").write_text("{}\n", encoding="utf-8")
            log = Path(td) / "phpstan.log"
            bindir = _fake_bin_dir(td)
            _logging_exe(
                repo / "vendor" / "bin" / "phpstan",
                log,
                "if '--debug' not in sys.argv:\n"
                "    sys.stderr.write('stream_socket_server(): Unable to connect: Operation not permitted\\n')\n"
                "    raise SystemExit(255)\n",
            )
            rc, payload = self._dead_code(repo, bindir)
            self.assertEqual(rc, 0, payload)
            self.assertEqual(payload["status"], "PASS")
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertNotIn("--debug", lines[0])
            self.assertIn("--debug", lines[1])

            log.unlink()
            _logging_exe(repo / "vendor" / "bin" / "phpstan", log, "sys.stderr.write('Found 3 errors\\n')\nraise SystemExit(1)\n")
            rc, payload = self._dead_code(repo, bindir)
            self.assertEqual(rc, 1)
            self.assertEqual(payload["status"], "FAIL")
            self.assertEqual(len(log.read_text(encoding="utf-8").splitlines()), 1)


class Stage1DigestAndExperienceTests(unittest.TestCase):
    def test_digest_keeps_sec_and_perf_before_noisy_rpc_sections(self) -> None:
        audit = _load_script("sp_audit_prep_stage1", "sp-audit-prep.py")
        self.assertEqual(
            audit.CROSSCUT_PRINT_ORDER,
            (
                "sec_surfaces", "swallowed_catch", "perf_leak_candidates", "unawaited_void",
                "legacy_echoes", "magic_limits", "rpc_ipc_calls",
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "src" / "rpc").mkdir(parents=True)
            (repo / "src" / "rpc2").mkdir(parents=True)
            (repo / "src" / "Sec.vue").write_text('<template><div v-html="x" /></template>\n', encoding="utf-8")
            (repo / "src" / "Leaky.ts").write_text("window.addEventListener('resize', onResize);\n", encoding="utf-8")
            for i in range(60):
                (repo / "src" / "rpc" / f"f{i:02d}.ts").write_text(
                    f"apiRpc.load{i}();\nexport const MAX_ROWS_{i} = 5;\n", encoding="utf-8"
                )
                (repo / "src" / "rpc2" / f"g{i:02d}.ts").write_text(f"export const MAX_ROWS_{i} = 5;\n", encoding="utf-8")
            buf = io.StringIO()
            with mock.patch.object(audit, "run_external_scanners", return_value=[]), contextlib.redirect_stdout(buf):
                self.assertEqual(audit.cmd_digest(repo, "all", ""), 0)
            out = buf.getvalue()
            self.assertIn("src/Sec.vue:1", out)
            self.assertIn("src/Leaky.ts:1", out)
            self.assertLess(out.index("[sec_surfaces]"), out.index("[perf_leak_candidates]"))
            self.assertLess(out.index("[perf_leak_candidates]"), out.index("[rpc_ipc_calls]"))
            self.assertIn("(+48 more; --json)", out)  # rpc_ipc_calls: 60 files, 12 shown
            self.assertIn("(+48 more; --json)", out.split("[magic_limits]")[1].split("[rpc_ipc_calls]")[0])
            self.assertNotIn("unused_css_tokens", out)
            self.assertNotIn("=== anchors", out, "empty anchor index must not emit a digest section")
            self.assertNotIn("run `sp-audit-prep.py crosscut`", out, "crosscut section must not be truncated")
            self.assertNotIn("Experience Cards:", out)
            self.assertNotIn("vue-vite", out)

            (repo / "src" / "Sec.vue").write_text('<template><div v-html="x" /></template>\n<!-- @spec BR-001 -->\n', encoding="utf-8")
            buf = io.StringIO()
            with mock.patch.object(audit, "run_external_scanners", return_value=[]), contextlib.redirect_stdout(buf):
                audit.cmd_digest(repo, "all", "")
            self.assertIn("=== anchors", buf.getvalue())
            self.assertIn("BR-001", buf.getvalue())
            cli = run_script("sp-audit-prep.py", ["anchors", str(repo / "src" / "rpc2"), "--json"])
            self.assertEqual(json.loads(cli.stdout)["totalIds"], 0, "anchors subcommand stays available when empty")

    def test_crosscut_skips_react_xss_duplicate_only_when_semgrep_verified(self) -> None:
        audit = _load_script("sp_audit_prep_react_xss", "sp-audit-prep.py")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "X.tsx").write_text("export const X = () => <div dangerouslySetInnerHTML={{ __html: h }} />;\n", encoding="utf-8")
            (repo / "src" / "Y.vue").write_text('<template><i v-html="h" /></template>\n', encoding="utf-8")

            def sec_files(scanners: list[dict]) -> set[str]:
                buf = io.StringIO()
                with mock.patch.object(audit, "run_external_scanners", return_value=scanners), contextlib.redirect_stdout(buf):
                    audit.cmd_crosscut(repo, "sec", "", True)
                return {h["file"] for h in json.loads(buf.getvalue())["hits"]["sec_surfaces"]}

            verified = [{"tool": "semgrep", "status": "VERIFIED", "count": 0, "severityCounts": {}, "findings": []}]
            self.assertEqual(sec_files(verified), {"src/Y.vue"})
            self.assertEqual(sec_files([{"tool": "semgrep", "status": "SKIPPED", "reason": "x"}]), {"src/X.tsx", "src/Y.vue"})

    def test_unified_symbol_extraction_shared_by_outline_and_repomap(self) -> None:
        import _sp_repomap as repomap
        import _sp_symbols as symbols

        audit = _load_script("sp_audit_prep_symbols", "sp-audit-prep.py")
        for stale in ("_extract_file_symbols", "JS_FN_RE", "PY_SYM_RE", "PHP_SYM_RE", "GO_SYM_RE", "VUE_TAG_RE"):
            self.assertFalse(hasattr(audit, stale), f"audit-prep must reuse _sp_symbols, not own {stale}")
        self.assertFalse(hasattr(repomap, "_regex_symbols"))
        self.assertFalse(hasattr(repomap, "TOP_RE"))
        self.assertIs(audit.extract_symbols, symbols.extract_symbols)

        ts = [
            "export const fetchRows = async (id: string) => {",
            "  return id;",
            "};",
            "export function plain(a: number) {}",
            "export default class Store {",
            "  async load(req: unknown) {",
            "    return req;",
            "  }",
            "}",
            "interface Hidden {}",
        ]
        names = [s["symbol"] for s in symbols.extract_symbols("src/a.ts", ts)]
        self.assertEqual(names, ["fetchRows", "plain", "Store", "load", "Hidden"])
        self.assertEqual(symbols.top_level_names("src/a.ts", "\n".join(ts)), ["fetchRows", "plain", "Store", "Hidden"])
        self.assertEqual(symbols.top_level_names("src/a.ts", "\n".join(ts), exported_only=True), ["fetchRows", "plain", "Store"])
        sfc = ["<script setup lang=\"ts\">", "export const helper = () => 1", "function local() {}", "</script>", "<template><i/></template>"]
        self.assertEqual([s["symbol"] for s in symbols.extract_symbols("A.vue", sfc)][:2], ["<script>", "helper"])
        self.assertEqual(symbols.top_level_names("A.vue", "\n".join(sfc), exported_only=True), ["helper"])
        self.assertEqual([s["symbol"] for s in symbols.extract_symbols("m.py", ["class A:", "    def x(self):", "async def run():"])], ["A", "run"])
        self.assertEqual([s["symbol"] for s in symbols.extract_symbols("a.php", ["<?php", "final class Foo {", "    public function bar() {}"])], ["Foo", "bar"])
        self.assertEqual([s["symbol"] for s in symbols.extract_symbols("m.go", ["package m", "func (r *R) Do() {}", "type T struct{}"])], ["Do", "T"])
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "Widget.vue").write_text("<script setup>\nexport const widgetHelper = () => 1\n</script>\n", encoding="utf-8")
            (repo / "src" / "util.ts").write_text("export const computeTotals = (a: number) => a;\n", encoding="utf-8")
            rmap = repomap.build_repomap(repo, tags=[])
            self.assertIn("computeTotals", rmap)
            self.assertIn("Widget", rmap)


class Stage2ContextAndGateTests(unittest.TestCase):
    def test_path_line_tokens_become_stage_files_with_focus_and_never_hit_rg(self) -> None:
        from _sp_context import build_context_pack, extract_keywords

        self.assertEqual(extract_keywords("Edit `src/mod.ts:10-25` and `src/mod.ts:40`."), ["src/mod.ts"])
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "mod.ts").write_text("export const a = 1;\n" * 240, encoding="utf-8")
            body = "Target files:\n- `src/mod.ts:10-25`\n- `src/mod.ts:40`\n"
            pack = build_context_pack(repo, body)
            self.assertIn("- `src/mod.ts` (240 L, exists; stage focus 10-25, 40)", pack)
            self.assertNotIn("0 hits", pack)
            self.assertNotIn("src/mod.ts:10-25`:", pack)
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ]", "body": body}
            prompt = waves.build_stage_prompt(stage, repo, "docs/PLAN.md", [], [])
            self.assertNotIn("0 hits", prompt)
            self.assertNotIn("## Repo Map", prompt)
            single = build_context_pack(repo, "Fix `src/mod.ts:120-180` now")
            self.assertIn("(240 L, exists; stage focus 120-180)", single)

    def test_root_level_file_with_line_range_becomes_stage_file(self) -> None:
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "my-plugin.php").write_text("<?php // x\n" * 60, encoding="utf-8")
            body = "Target files:\n- `my-plugin.php:10-30`\n"
            pack = build_context_pack(repo, body)
            self.assertIn("Files named by stage", pack)
            self.assertIn("- `my-plugin.php` (60 L, exists; stage focus 10-30)", pack)
            self.assertNotIn("0 hits", pack)
            self.assertNotIn("new file to create", pack)
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ]", "body": body}
            prompt = waves.build_stage_prompt(stage, repo, "docs/PLAN.md", [], [])
            self.assertIn("Files named by stage", prompt)
            self.assertIn("stage focus 10-30", prompt)
            self.assertNotIn("0 hits", prompt)
            self.assertNotIn("## Repo Map", prompt)

    def test_polyglot_repo_collects_npm_composer_and_python_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "package.json").write_text(
                json.dumps({"scripts": {"typecheck": "tsc --noEmit", "test": "vitest run", "build": "vite build"}}),
                encoding="utf-8",
            )
            (repo / "composer.json").write_text(
                json.dumps({"scripts": {"analyse": "phpstan analyse", "test": "phpunit"}}), encoding="utf-8"
            )
            with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n in ("composer", "pytest", "ruff") else None):
                info = waves.detect_gate_commands(repo)
            for cmd in (
                "npm run typecheck", "npm run test", "npm run build",
                "composer run analyse --no-interaction", "composer run test --no-interaction",
            ):
                self.assertIn(cmd, info["full"])
            self.assertEqual(info["source"], "auto")
            self.assertFalse(any("unittest" in c for c in info["full"]), "no .py files: no python gate")

            (repo / "tools").mkdir()
            (repo / "tools" / "gen.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_gen.py").write_text("x = 1\n", encoding="utf-8")
            with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n in ("composer", "pytest", "ruff") else None):
                info = waves.detect_gate_commands(repo)
            self.assertTrue(any("unittest" in c or c.startswith("pytest") for c in info["full"]), info["full"])
            self.assertIn("npm run typecheck", info["full"])

    def test_stage_and_final_sync_prompts_emit_zero_stack_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "App.vue").write_text("<template/>\n", encoding="utf-8")
            (repo / "composer.json").write_text("{}\n", encoding="utf-8")
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ]", "body": "Edit `src/App.vue`."}
            prompt = waves.build_stage_prompt(stage, repo, "docs/PLAN.md", [], [], plugin_root=PLUGIN_ROOT)
            self.assertNotIn("Stack Guardrails", prompt)
            self.assertNotIn("vue-vite", prompt)
            self.assertNotIn("php-static", prompt)

            sync = waves.build_final_sync_prompt(repo, PLUGIN_ROOT, "prescan-ok", ["src/App.vue"])
            self.assertNotIn("Stack Guardrails", sync)
            self.assertNotIn("vue-vite", sync)
            self.assertNotIn("php-static", sync)

    def test_runner_halts_without_gate_when_code_exists_unless_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            (repo / "src").mkdir()
            (repo / "src" / "existing.ts").write_text("export const e = 1;\n", encoding="utf-8")
            base = {"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False}
            roles: list[str] = []
            report, logs = _run_runner(dict(base), _make_agent(repo, [("src/a.ts", 3)], roles))
            self.assertEqual(report["haltedReason"], "no_gate_configured")
            self.assertIn("allow_no_gate", report["haltedDetail"])
            self.assertIn("Gate-Full", report["haltedDetail"])
            self.assertEqual(report["completed"], [])
            self.assertEqual(roles, [], "no worker may run before a gate exists")
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))

            report, _ = _run_runner({**base, "allow_no_gate": True}, _make_agent(repo, [("src/a.ts", 3)], roles))
            self.assertIsNone(report["haltedReason"], report)
            self.assertEqual(report["completed"], ["Stage-1"])

        with tempfile.TemporaryDirectory() as td:  # greenfield repo (no production code yet) is not blocked
            repo = _init_feature_repo(td)
            report, _ = _run_runner(
                {"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False},
                _make_agent(repo, [("src/a.ts", 3)], []),
            )
            self.assertIsNone(report["haltedReason"], report)

    def test_runner_final_sync_summary_keeps_4k_audit_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            inner = _make_agent(repo, [("src/a.ts", 60), ("src/b.ts", 60)], [])

            async def agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role == "Final Sync Audit":
                    return "A" * 3800
                return await inner(prompt, schema=schema, role=role, type_name=type_name, workspace=workspace, model=model)

            with mock.patch.object(waves, "run_final_prescan", return_value="prescan-ok"):
                report, _ = _run_runner({"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"]}, agent)
            self.assertTrue(report["finalSyncRan"], report)
            self.assertEqual(report["finalSyncSummary"], "A" * 3800)

    def test_polyglot_paths_validators_symbols_anchors_and_dead_code(self) -> None:
        common = _load_script("sp_common_poly", "_sp_common.py")
        verify = _load_script("sp_verify_poly", "sp-verify.py")
        symbols = _load_script("sp_symbols_poly", "_sp_symbols.py")
        audit = _load_script("sp_audit_poly", "sp-audit-prep.py")
        tools = _load_script("sp_audit_tools_poly", "_sp_audit_tools.py")

        for prod in (
            "src/lib.rs", "app/Main.java", "app/App.kt", "src/Service.cs", "Sources/App.swift",
            "src/core.cpp", "lib/main.dart", "lib/worker.ex", "src/Core.scala", "src/main.zig", "src/pages/index.astro",
        ):
            self.assertTrue(common.is_prod_code_path(prod), prod)
        for skipped in ("Pods/Foo/Bar.swift", "DerivedData/Build/App.swift", "_build/dev/lib.ex", "zig-out/bin/main.zig"):
            self.assertFalse(common.is_prod_code_path(skipped), skipped)

        for tool_cmd in ("cargo clippy", "ktlint", "swiftlint", "dart analyze", "dotnet build", "credo", "clang-tidy", "tflint"):
            self.assertIsNotNone(verify.VALIDATOR_TOOL_RE.search(tool_cmd), tool_cmd)

        rs_syms = [s["symbol"] for s in symbols.extract_symbols("src/lib.rs", ["pub(crate) async fn handle_req() {}"])]
        ex_syms = [s["symbol"] for s in symbols.extract_symbols("lib/app.ex", ["defmodule App.Worker do", "defp run(x), do: x"])]
        sw_syms = [s["symbol"] for s in symbols.extract_symbols("App.swift", ["actor SessionStore {", "protocol AuthClient {"])]
        cs_syms = [s["symbol"] for s in symbols.extract_symbols("Dto.cs", ["public record UserDto(string Id);"])]
        sc_syms = [s["symbol"] for s in symbols.extract_symbols("Model.scala", ["case class Order(id: String)"])]
        self.assertIn("handle_req", rs_syms)
        self.assertEqual(ex_syms, ["App", "run"])
        self.assertEqual(sw_syms, ["SessionStore", "AuthClient"])
        self.assertIn("UserDto", cs_syms)
        self.assertIn("Order", sc_syms)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "lib.rs").write_text("// @spec BR-001\npub fn ok() {}\n", encoding="utf-8")
            (repo / "src" / "App.swift").write_text("// @spec BR-002\nactor Store {}\n", encoding="utf-8")
            (repo / "src" / "worker.ex").write_text("# @spec BR-003\ndefmodule Worker do\nend\n", encoding="utf-8")
            idx = audit._collect_anchor_index(repo)
            self.assertIn("BR-001", idx)
            self.assertIn("BR-002", idx)
            self.assertIn("BR-003", idx)

            (repo / "Cargo.toml").write_text("[package]\nname='demo'\n", encoding="utf-8")
            (repo / "pubspec.yaml").write_text("name: demo\ndependencies:\n  flutter:\n    sdk: flutter\n", encoding="utf-8")
            (repo / "Gemfile").write_text("source 'https://rubygems.org'\n", encoding="utf-8")
            (repo / "Package.swift").write_text("// swift-tools-version:5.9\n", encoding="utf-8")
            ok_proc = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch("shutil.which", return_value="/usr/bin/stub"), mock.patch.object(tools, "_run_analyzer", return_value=ok_proc):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = tools.run_dead_code(repo, True)
            self.assertEqual(rc, 0)
            ran = {c["tool"] for c in json.loads(buf.getvalue())["checks"]}
            for expected in ("cargo-check", "flutter-analyze", "rubocop", "swiftlint"):
                self.assertIn(expected, ran, ran)


if __name__ == "__main__":
    unittest.main()
