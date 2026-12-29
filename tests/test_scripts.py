#!/usr/bin/env python3
"""Zero-dependency regression test suite for Spec Pipeline scripts and plugin contracts."""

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

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from _sp_audit_tools import parse_semgrep_results  # noqa: E402
import _sp_waves as waves  # noqa: E402


def run_script(
    script_name: str, args: list[str], stdin_data: str | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name), *args],
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=15,
        env=merged_env,
        check=False,
    )


class TestSpGuard(unittest.TestCase):
    def _guard(self, payload: dict | list | None, data_dir: Path) -> tuple[int, dict]:
        proc = run_script(
            "sp-guard.py",
            [],
            stdin_data=json.dumps(payload),
            env={"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(data_dir)},
        )
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_destructive_git_bypass_matrix(self) -> None:
        bypasses = [
            "git -C . reset --hard HEAD",
            "git --no-pager reset --hard",
            "git reset HEAD --hard",
            "git clean --force -d",
            "git checkout HEAD -- .",
            "git restore .",
            "git push origin +main",
            "git push origin main \\\n --force",
            "GIT reset --hard",
            '"/usr/bin/git" reset --hard',
            'git "reset" --hard',
        ]
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            for cmd in bypasses:
                with self.subTest(cmd=cmd):
                    rc, out = self._guard(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": "c1",
                            "lastUserInput": "please check status",
                            "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        },
                        dd,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(out.get("decision"), "deny", f"Command bypassed guard: {cmd}")

    def test_force_in_prompt_and_negation_do_not_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            for prompt in (
                "Run npm test --force",
                "Never run git reset --hard",
                "Do not run git reset --hard",
            ):
                rc, out = self._guard(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "c2",
                        "lastUserInput": prompt,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "git reset --hard"}},
                    },
                    dd,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), "deny", f"Prompt bypassed guard: {prompt}")

    def test_swarm_opt_in_negation_and_bad_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            dd.mkdir(parents=True)
            (dd / "guard-policy.json").write_text(json.dumps({"limits": {"swarmOptInTokens": "/"}}), encoding="utf-8")
            rc, out = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c3",
                    "lastUserInput": "don't use /swarm please",
                    "toolCall": {"name": "swarm", "args": {"action": "add"}},
                },
                dd,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.get("decision"), "deny")

    def test_stop_loss_resets_on_successful_edit_and_omits_plan_or_arch_refs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "ws"
            ws.mkdir()
            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                    "error": "target not found",
                },
                dd,
            )
            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                },
                dd,
            )
            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                    "error": "target not found",
                },
                dd,
            )
            rc, out = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                },
                dd,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.get("decision"), "allow")

            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                    "error": "target not found again",
                },
                dd,
            )
            _, denied = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                },
                dd,
            )
            self.assertEqual(denied.get("decision"), "deny")
            self.assertNotIn("enter_plan_mode", denied.get("reason", ""))
            self.assertNotIn("sp-architect", denied.get("reason", ""))

    def test_parallel_batch_distinct_files_not_blocked_after_two_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "ws"
            ws.mkdir()
            for f in ("b.py", "c.py"):
                self._guard(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": "c5p",
                        "lastUserInput": "batch fix",
                        "workspacePaths": [str(ws)],
                        "toolCall": {"name": "edit_file", "args": {"Path": f}},
                        "error": "target not found",
                    },
                    dd,
                )
            _, allow_d = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c5p",
                    "lastUserInput": "batch fix",
                    "toolCall": {"name": "edit_file", "args": {"Path": "d.py"}},
                },
                dd,
            )
            self.assertEqual(allow_d.get("decision"), "allow")

            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c5p",
                    "lastUserInput": "batch fix",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "b.py"}},
                    "error": "target not found again",
                },
                dd,
            )
            _, deny_b = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c5p",
                    "lastUserInput": "batch fix",
                    "toolCall": {"name": "edit_file", "args": {"Path": "b.py"}},
                },
                dd,
            )
            self.assertEqual(deny_b.get("decision"), "deny")

            for idx in range(6):
                self._guard(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": "c6g",
                        "lastUserInput": "global storm",
                        "workspacePaths": [str(ws)],
                        "toolCall": {"name": "edit_file", "args": {"Path": f"f{idx}.py"}},
                        "error": "target not found",
                    },
                    dd,
                )
            _, deny_global = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c6g",
                    "lastUserInput": "global storm",
                    "toolCall": {"name": "edit_file", "args": {"Path": "f99.py"}},
                },
                dd,
            )
            self.assertEqual(deny_global.get("decision"), "deny")

    def test_non_dict_stdin_and_stop_preserves_dirty_on_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "ws"
            ws.mkdir()
            (ws / "AGENTS.md").write_text("# Agents\nTBD\n", encoding="utf-8")

            rc_null, _ = self._guard(None, dd)
            self.assertEqual(rc_null, 0)
            rc_list, _ = self._guard([1, 2, 3], dd)
            self.assertEqual(rc_list, 0)

            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c5",
                    "lastUserInput": "edit",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "AGENTS.md"}},
                },
                dd,
            )
            _, stop1 = self._guard(
                {
                    "hookEventName": "Stop",
                    "conversationId": "c5",
                    "lastUserInput": "edit",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "workspacePaths": [str(ws)],
                },
                dd,
            )
            self.assertEqual(stop1.get("decision"), "continue")
            _, stop_same = self._guard(
                {
                    "hookEventName": "Stop",
                    "conversationId": "c5",
                    "lastUserInput": "edit",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "workspacePaths": [str(ws)],
                },
                dd,
            )
            self.assertEqual(stop_same.get("decision"), "continue", "same prompt keeps the dirty write")
            _, stop2 = self._guard(
                {
                    "hookEventName": "Stop",
                    "conversationId": "c5",
                    "lastUserInput": "done?",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "workspacePaths": [str(ws)],
                },
                dd,
            )
            self.assertEqual(stop2.get("decision"), "allow", "a new user prompt must not inherit a stale dirtyWrite")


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


class TestSpWaves(unittest.TestCase):
    def test_parse_plan_stages_and_verify_done(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plan = Path(td) / "PLAN.md"
            plan.write_text(
                "# Plan\n\n"
                "```md\n## Stage-99 [ ] Ignored inside fence\n```\n\n"
                "## Stage-1 — Setup [x]\nDone body\n\n"
                "## Stage-2 — Core `[ ]`\nImplement core logic\n\n"
                "## Wave 3 [ ]\nPolish UI\n",
                encoding="utf-8",
            )
            pending = waves.parse_plan_stages(plan)
            self.assertEqual([s["id"] for s in pending], ["Stage-2", "Wave-3"])
            self.assertIn("Implement core logic", pending[0]["body"])
            self.assertEqual([s["id"] for s in waves.parse_plan_stages(plan, ["wave-3"])], ["Wave-3"])
            self.assertTrue(waves.verify_stage_marked_done(plan, "Stage-1"))
            self.assertFalse(waves.verify_stage_marked_done(plan, "Stage-2"))

    def test_detect_gate_commands_agents_and_package_json_skips_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "package.json").write_text(
                json.dumps({
                    "scripts": {
                        "typecheck": "vue-tsc --noEmit",
                        "lint": "eslint .",
                        "knip": "knip",
                        "test": "vitest run",
                        "test:e2e": "playwright test",
                        "build": "vite build",
                    }
                }),
                encoding="utf-8",
            )
            auto = waves.detect_gate_commands(repo)
            self.assertEqual(auto["source"], "auto")
            self.assertEqual(
                auto["full"],
                ["npm run typecheck", "npm run lint", "npm run knip", "npm run test", "npm run build"],
            )
            self.assertEqual(auto["skippedE2e"], ["npm run test:e2e"])

            (repo / "AGENTS.md").write_text(
                "# Repo\n- Gate-Fast: `npm run test -- fast.test.ts`\n"
                "- **Gate-Full:** `npm run typecheck`, `npm run lint`, `npx playwright test`\n",
                encoding="utf-8",
            )
            from_agents = waves.detect_gate_commands(repo)
            self.assertEqual(from_agents["source"], "agents")
            self.assertEqual(from_agents["fast"], ["npm run test -- fast.test.ts"])
            self.assertEqual(from_agents["full"], ["npm run typecheck", "npm run lint"])
            self.assertEqual(from_agents["skippedE2e"], ["npx playwright test"])

    def test_run_deterministic_gate_and_branch_safe_wip_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "main", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
            (repo / "a.txt").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            # Protected branch main skips WIP commit
            (repo / "a.txt").write_text("changed on main\n", encoding="utf-8")
            on_main = waves.maybe_wip_commit(repo, "Stage-1", "test main", "auto")
            self.assertEqual(on_main["status"], "skipped")
            self.assertIn("protected branch", on_main["reason"])

            # Protected branch master skips WIP commit
            subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", "master"], check=True)
            on_master = waves.maybe_wip_commit(repo, "Stage-1", "test master", "auto")
            self.assertEqual(on_master["status"], "skipped")

            # Feature branch commits when dirty, skips when auto_commit=off or clean
            subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", "feat/wave-demo"], check=True)
            off_res = waves.maybe_wip_commit(repo, "Stage-1", "test off", "off")
            self.assertEqual(off_res["status"], "skipped")
            ok_res = waves.maybe_wip_commit(repo, "Stage-1", "add wave feature", "auto")
            self.assertEqual(ok_res["status"], "committed")
            self.assertEqual(ok_res["branch"], "feat/wave-demo")
            self.assertTrue(ok_res["sha"])
            clean_res = waves.maybe_wip_commit(repo, "Stage-2", "nothing new", "auto")
            self.assertEqual(clean_res["status"], "skipped")

            # Deterministic gate pass & fail
            pass_g = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["python3 -c 'print(42)'"])
            self.assertTrue(pass_g["passed"], pass_g)
            fail_g = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["python3 -c 'import sys; sys.exit(2)'"])
            self.assertFalse(fail_g["passed"])
            self.assertEqual(fail_g["failedCmd"], "python3 -c 'import sys; sys.exit(2)'")

    def test_wave_runner_compiles_with_top_level_await(self) -> None:
        runner = PLUGIN_ROOT / "scripts" / "sp-wave-runner.py"
        src = runner.read_text(encoding="utf-8")
        compile(src, str(runner), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        self.assertIn("sp-wave-worker", src)
        self.assertIn("waves.mark_stage_done", src)
        self.assertIn("changed_all", src)

    def test_mark_stage_done_and_scoped_prompts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "app.ts").write_text("export const a = 1;\n", encoding="utf-8")
            plan = repo / "docs" / "PLAN.md"
            plan.parent.mkdir()
            plan.write_text(
                "# Plan\n\n"
                "```md\n## Stage-1 [ ] Fenced must not flip\n```\n\n"
                "## Stage-1 [ ] First\nBody 1\n\n"
                "## Stage-2 — Second `[ ]`\nBody 2\n",
                encoding="utf-8",
            )
            self.assertTrue(waves.mark_stage_done(plan, "Stage-1"))
            self.assertTrue(waves.verify_stage_marked_done(plan, "Stage-1"))
            self.assertFalse(waves.verify_stage_marked_done(plan, "Stage-2"))
            self.assertIn("```md\n## Stage-1 [ ] Fenced must not flip\n```", plan.read_text(encoding="utf-8"))

            self.assertTrue(waves.mark_stage_done(plan, "Stage-2"))
            self.assertTrue(waves.verify_stage_marked_done(plan, "Stage-2"))
            self.assertFalse(waves.mark_stage_done(plan, "Stage-99"))

            stage_prompt = waves.build_stage_prompt(
                {"id": "Stage-2", "rawHeading": "## Stage-2 — Second `[ ]`", "body": "Fix X"},
                repo,
                "docs/PLAN.md",
                ["npx vitest run tests/unit/a.test.ts"],
                ["npm run typecheck", "npm run lint"],
            )
            self.assertIn("full `Gate-Full`", stage_prompt)
            self.assertIn("npm run typecheck", stage_prompt)
            self.assertIn("Stage-2", stage_prompt)
            worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
            self.assertIn("Direct execution mode", worker_md)
            self.assertIn("dependency/build directories", worker_md)

            final_prompt = waves.build_final_sync_prompt(
                repo,
                PLUGIN_ROOT,
                "prescan-ok",
                [str(repo / "src" / "app.ts"), "node_modules/pinia/dist/pinia.mjs", "docs/PLAN.md", "src/app.ts"],
            )
            self.assertIn("- `src/app.ts`", final_prompt)
            self.assertNotIn("pinia.mjs", final_prompt)
            self.assertNotIn("docs/PLAN.md", final_prompt)
            self.assertIn("NEVER scan the entire repository", final_prompt)


class TestPluginMetaAndCohesion(unittest.TestCase):
    def test_v4_structure_budgets_and_stale_ref_hygiene(self) -> None:
        pj = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(pj.get("version"), "5.3.0")
        self.assertLessEqual(len(pj.get("suggestedPrompts", [])), 3)
        self.assertFalse((PLUGIN_ROOT / ".DS_Store").exists())

        skills = {p.name for p in (PLUGIN_ROOT / "skills").iterdir() if p.is_dir()}
        self.assertEqual(
            skills,
            {"sp-blueprint", "sp-build", "sp-debug", "sp-discover", "sp-plan", "sp-ship", "sp-sync", "sp-tasks", "sp-update"},
        )
        agents = {p.name for p in (PLUGIN_ROOT / "agents").iterdir() if p.is_file()}
        self.assertEqual(agents, {"sp-cold-eyes.md", "sp-wave-worker.md"})
        scripts = {p.name for p in (PLUGIN_ROOT / "scripts").glob("*.py")}
        self.assertEqual(
            scripts,
            {
                "_sp_audit_tools.py", "_sp_common.py", "_sp_context.py", "_sp_harness_audit.py", "_sp_radar.py", "_sp_repomap.py",
                "_sp_session_hooks.py", "_sp_symbols.py", "_sp_waves.py",
                "migrate-sheets-to-github.py",
                "sp-audit-prep.py", "sp-context.py", "sp-guard.py", "sp-handoff.py", "sp-mcp-dashboard.py", "sp-preflight.py",
                "sp-tasks.py", "sp-trim.py", "sp-update.py", "sp-verify.py", "sp-wave-runner.py",
            },
        )
        self.assertEqual(len(scripts), 21)

        harness_mod = _load_script("sp_harness_audit_meta", "_sp_harness_audit.py")
        mcp_chk = harness_mod._check_mcp_hygiene(PLUGIN_ROOT, config_dir=PLUGIN_ROOT)
        self.assertEqual(mcp_chk["status"], "PASS", mcp_chk)

        cold_eyes = (PLUGIN_ROOT / "agents" / "sp-cold-eyes.md").read_text(encoding="utf-8")
        fm_match = re.match(r"^---\s*\n(.*?)\n---", cold_eyes, re.DOTALL)
        self.assertIsNotNone(fm_match, "sp-cold-eyes.md missing frontmatter")
        tools_match = re.search(r"^\s*tools\s*:\s*\[([^\]]*)\]", fm_match.group(1), re.MULTILINE)
        self.assertIsNotNone(tools_match, "sp-cold-eyes.md missing tools allowlist")
        declared_tools = [t.strip().strip("\"'") for t in tools_match.group(1).split(",") if t.strip()]
        self.assertEqual(declared_tools, ["read_file", "send_message"])

        for removed in (
            "experience",
            "experience/index.json",
            "CORE.md",
            "templates",
            "agents/sp-architect.md",
            "skills/sp-review",
            "skills/sp-init",
            "skills/sp-refactor",
            "skills/sp-sync/references",
            "scripts/sp-sync.py",
            "scripts/_sp_sync_ledger.py",
            "scripts/sp-workbench.py",
            "scripts/_sp_workbench_export.py",
            "experience/file-workbench.md",
            "references/cheatsheet.md",
            "tests/test_workbench.mjs",
        ):
            self.assertFalse((PLUGIN_ROOT / removed).exists(), f"Removed artifact still exists: {removed}")

        rules_path = PLUGIN_ROOT / "rules" / "AGENTS.md"
        rules_bytes = rules_path.read_bytes()
        self.assertLessEqual(len(rules_bytes), 1800, f"rules/AGENTS.md too big: {len(rules_bytes)} B")
        self.assertFalse(rules_bytes.decode("utf-8").lstrip().startswith("---"))
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", rules_bytes.decode("utf-8")), "Cyrillic text in rules/AGENTS.md")

        vert_bytes = (PLUGIN_ROOT / "references" / "verticals.md").read_bytes()
        self.assertLessEqual(len(vert_bytes), 2200, f"references/verticals.md too big: {len(vert_bytes)} B")

        handoff_path = PLUGIN_ROOT / "references" / "handoff.md"
        self.assertTrue(handoff_path.is_file(), "references/handoff.md missing")
        handoff_bytes = handoff_path.read_bytes()
        self.assertLessEqual(len(handoff_bytes), 2200, f"references/handoff.md too big: {len(handoff_bytes)} B")
        handoff_txt = handoff_bytes.decode("utf-8")
        self.assertTrue(all(ord(ch) < 128 for ch in handoff_txt), "references/handoff.md must be ASCII-only")
        self.assertIn("execute", handoff_txt)
        self.assertIn("pause", handoff_txt)
        self.assertIn("120K-199K", handoff_txt)
        self.assertIn("200K+", handoff_txt)
        self.assertNotIn("120K-249K", handoff_txt)
        self.assertNotIn("250K+", handoff_txt)
        self.assertIn("scripts/sp-handoff.py", handoff_txt)
        self.assertIn("GitHub Issue", handoff_txt)

        gitignore_lines = [
            ln.strip() for ln in (PLUGIN_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn(".vscode/", gitignore_lines, ".gitignore must ignore .vscode/")

        banned = (
            "Neon High",
            "Neon XHigh",
            "enter_plan_mode",
            "exit_plan_mode",
            "CORE.md",
            "sp-workbench",
            "sp-sync.py",
            "sp-architect",
            "/sp-review",
            ".sync/",
        )
        local_user_re = re.compile(r"/Users/[A-Za-z0-9._-]+/")
        guided_re = re.compile(r"\bguided\b")
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        for path in PLUGIN_ROOT.rglob("*"):
            if not path.is_file() or {"tests", "__pycache__", ".git"} & set(path.parts):
                continue
            if path.suffix in (".md", ".py", ".js", ".css", ".html", ".json", ".yml", ".svg", ".sh"):
                txt = path.read_text(encoding="utf-8", errors="replace")
                for needle in banned:
                    self.assertNotIn(needle, txt, f"Banned token {needle!r} in {path}")
                self.assertIsNone(local_user_re.search(txt), f"Local macOS user path in {path}")
                self.assertIsNone(guided_re.search(txt), f"Stale 'guided' token in {path}")
                self.assertIsNone(emoji_re.search(txt), f"Emoji character found in {path}")

        for path in (PLUGIN_ROOT / "scripts").glob("*.py"):
            loc = len(path.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, 800, f"{path.name} is {loc} LOC (> 800)")

    def test_deploy_local_script_security_and_behavior(self) -> None:
        deploy_sh = PLUGIN_ROOT / "scripts" / "deploy-local.sh"
        self.assertTrue(deploy_sh.is_file(), "scripts/deploy-local.sh missing")
        self.assertTrue(os.access(deploy_sh, os.X_OK), "scripts/deploy-local.sh must be executable")

        syntax = subprocess.run(["bash", "-n", str(deploy_sh)], capture_output=True, text=True, check=False)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        src = deploy_sh.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)
        self.assertIn('python3 -B -m unittest discover -s tests -p "test_*.py" -v', src)
        self.assertIn("python3 -B scripts/sp-verify.py . --strict-budgets --full-scan", src)
        self.assertIn("SP_SKIP_GATE", src)
        self.assertIn("$HOME/.gemini/config/plugins/spec-pipeline", src)
        self.assertIn("$HOME/.gemini/antigravity/sp-data/backups", src)
        self.assertIn("MAX_BACKUPS=5", src)
        self.assertIn("rsync", src)
        self.assertIn("--delete", src)
        for excl in (
            "--exclude=.git",
            "--exclude=.vscode",
            "--exclude=__pycache__",
            "--exclude=.pytest_cache",
            "--exclude=.DS_Store",
            "--exclude=docs/PLAN.md",
            "--exclude=.deploy-meta.json",
        ):
            self.assertIn(excl, src, f"Missing rsync exclude: {excl}")

        # SEC-005: deploy-local.sh never writes to hooks.json or agy-security-guard
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "hooks.json" in stripped or "agy-security-guard" in stripped:
                self.assertNotRegex(
                    stripped,
                    r"\b(cp|mv|rm|rsync|tee|touch|chmod|chown|sed\s+-i)\b|>\s*",
                    f"Potential write to protected security path in deploy-local.sh: {stripped}",
                )

        # SEC-005: no hook, python script, or sidecar invokes deploy-local.sh
        hooks_txt = (PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8")
        self.assertNotIn("deploy-local.sh", hooks_txt)
        for p in (PLUGIN_ROOT / "scripts").glob("*.py"):
            self.assertNotIn("deploy-local.sh", p.read_text(encoding="utf-8"), p.name)
        sidecars_dir = PLUGIN_ROOT / "sidecars"
        if sidecars_dir.is_dir():
            for p in sidecars_dir.rglob("*"):
                if p.is_file():
                    self.assertNotIn("deploy-local.sh", p.read_text(encoding="utf-8"), str(p))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target"
            backups = root / "backups"
            env = {
                **os.environ,
                "SP_SKIP_GATE": "1",
                "SP_TARGET_DIR": str(target),
                "SP_BACKUP_DIR": str(backups),
            }

            # Unknown CLI args exit 1 (exit 2 is strictly reserved for --check drift)
            bad_arg = subprocess.run([str(deploy_sh), "--unknown-flag"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(bad_arg.returncode, 1, bad_arg.stderr + bad_arg.stdout)

            # Mutually exclusive flags exit 1
            conflict = subprocess.run(
                [str(deploy_sh), "--check", "--rollback"], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(conflict.returncode, 1, conflict.stderr + conflict.stdout)

            # --check on missing target exits 2 with DRIFT and makes zero writes
            check_missing = subprocess.run([str(deploy_sh), "--check"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(check_missing.returncode, 2, check_missing.stderr + check_missing.stdout)
            self.assertIn("DRIFT", check_missing.stdout)
            self.assertFalse(target.exists(), "--check must not create target")
            self.assertFalse(backups.exists(), "--check must not create backups")

            # --rollback with no backups exits 1
            rb_empty = subprocess.run([str(deploy_sh), "--rollback"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(rb_empty.returncode, 1, rb_empty.stderr + rb_empty.stdout)

            # --dry-run creates neither target contents, backups, nor .deploy-meta.json
            dry = subprocess.run([str(deploy_sh), "--dry-run"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(dry.returncode, 0, dry.stderr + dry.stdout)
            self.assertFalse(backups.exists(), "--dry-run must not create backups")
            self.assertFalse((target / "plugin.json").exists(), "--dry-run must not copy files")
            self.assertFalse((target / ".deploy-meta.json").exists(), "--dry-run must not write .deploy-meta.json")

            # Seed stale file and run 7 consecutive deploys -> retains newest 5 backups
            target.mkdir(parents=True)
            stale = target / "stale-file.txt"
            stale.write_text("old", encoding="utf-8")
            for i in range(7):
                run = subprocess.run([str(deploy_sh)], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(run.returncode, 0, f"deploy #{i + 1} failed: {run.stderr}\n{run.stdout}")

            self.assertTrue((target / "plugin.json").is_file())
            self.assertTrue((target / "scripts" / "sp-verify.py").is_file())
            self.assertFalse(stale.exists(), "rsync --delete must remove stale target files")
            for excl_rel in (".git", ".vscode", "__pycache__", ".pytest_cache", ".DS_Store", "docs/PLAN.md"):
                self.assertFalse((target / excl_rel).exists(), f"Excluded path synced to target: {excl_rel}")

            kept = sorted(p.name for p in backups.iterdir() if p.is_dir() and p.name.startswith("spec-pipeline-"))
            self.assertEqual(len(kept), 5, f"Expected 5 retained backups, got {kept}")

            # Verify .deploy-meta.json stamp fields and atomicity (no stray tmp files)
            meta_path = target / ".deploy-meta.json"
            self.assertTrue(meta_path.is_file(), ".deploy-meta.json missing after apply")
            self.assertEqual(list(target.glob(".deploy-meta.json.tmp*")), [])
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertEqual(set(meta.keys()), {"version", "gitSha", "dirty", "deployedAt", "fileCount"})
            expected_version = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]
            self.assertEqual(meta["version"], expected_version)
            self.assertIsInstance(meta["gitSha"], str)
            self.assertTrue(meta["gitSha"])
            self.assertIsInstance(meta["dirty"], bool)
            self.assertIsInstance(meta["deployedAt"], str)
            self.assertTrue(meta["deployedAt"].endswith("Z"), f"Unexpected deployedAt: {meta['deployedAt']}")
            actual_file_count = sum(
                1
                for _r, _d, files in os.walk(target)
                for name in files
                if name != ".deploy-meta.json"
            )
            self.assertEqual(meta["fileCount"], actual_file_count)

            # --check when synced exits 0 with SYNCED (ignores .deploy-meta.json) and creates no backups
            check_ok = subprocess.run([str(deploy_sh), "--check"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(check_ok.returncode, 0, check_ok.stderr + check_ok.stdout)
            self.assertIn("SYNCED", check_ok.stdout)
            self.assertEqual(
                sorted(p.name for p in backups.iterdir() if p.is_dir() and p.name.startswith("spec-pipeline-")),
                kept,
            )

            # --check when drifted exits 2 with DRIFT (2 files differ) + file list and makes zero writes
            (target / "README.md").write_text("drifted content\n", encoding="utf-8")
            extra_file = target / "extra-drift.txt"
            extra_file.write_text("unexpected\n", encoding="utf-8")
            check_drift = subprocess.run([str(deploy_sh), "--check"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(check_drift.returncode, 2, check_drift.stderr + check_drift.stdout)
            self.assertIn("DRIFT (2 files differ)", check_drift.stdout)
            self.assertIn("README.md", check_drift.stdout)
            self.assertIn("extra-drift.txt", check_drift.stdout)
            self.assertTrue(extra_file.exists(), "--check must be read-only")
            self.assertEqual((target / "README.md").read_text(encoding="utf-8"), "drifted content\n")

            # --rollback --dry-run does not mutate target
            rb_dry = subprocess.run(
                [str(deploy_sh), "--rollback", "--dry-run"], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(rb_dry.returncode, 0, rb_dry.stderr + rb_dry.stdout)
            self.assertIn("[dry-run]", rb_dry.stdout)
            self.assertTrue(extra_file.exists(), "--rollback --dry-run must not mutate target")

            # --rollback restores newest backup cleanly
            newest_backup = backups / kept[-1]
            marker = newest_backup / "rollback-marker.txt"
            marker.write_text("from-backup\n", encoding="utf-8")
            rb_run = subprocess.run([str(deploy_sh), "--rollback"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(rb_run.returncode, 0, rb_run.stderr + rb_run.stdout)
            self.assertTrue((target / "rollback-marker.txt").is_file())
            self.assertEqual((target / "rollback-marker.txt").read_text(encoding="utf-8"), "from-backup\n")
            self.assertFalse(extra_file.exists(), "--rollback must remove extra target files via --delete")

            # Pre-rsync uchg guard on target/mcp_config.json aborts apply and rollback before mutation
            target_mcp = target / "mcp_config.json"
            self.assertTrue(target_mcp.is_file())
            fake_bin = root / "fake-bin"
            fake_bin.mkdir()
            fake_stat = fake_bin / "stat"
            fake_stat.write_text("#!/usr/bin/env bash\necho 'uchg'\n", encoding="utf-8")
            fake_stat.chmod(0o755)
            uchg_env = {**env, "PATH": f"{fake_bin}:{env['PATH']}"}
            real_uchg_used = False
            if sys.platform == "darwin":
                ch_res = subprocess.run(["chflags", "uchg", str(target_mcp)], capture_output=True, text=True, check=False)
                if ch_res.returncode == 0:
                    real_uchg_used = True
                    uchg_env = env
            try:
                backups_before = sorted(p.name for p in backups.iterdir() if p.is_dir())
                for args in ([], ["--rollback"]):
                    blocked = subprocess.run(
                        [str(deploy_sh), *args], env=uchg_env, capture_output=True, text=True, check=False
                    )
                    self.assertEqual(blocked.returncode, 1, f"uchg guard should exit 1 for {args}: {blocked.stderr}")
                    self.assertIn("uchg", blocked.stderr)
                    self.assertIn("chflags nouchg", blocked.stderr)
                self.assertEqual(
                    sorted(p.name for p in backups.iterdir() if p.is_dir()),
                    backups_before,
                    "uchg guard must abort before creating backups",
                )
            finally:
                if real_uchg_used:
                    subprocess.run(["chflags", "nouchg", str(target_mcp)], capture_output=True, text=True, check=False)

            # Safety guard rejects hooks.json and agy-security-guard targets
            for bad_name in ("hooks.json", "agy-security-guard"):
                bad_target = root / bad_name
                bad_env = {**env, "SP_TARGET_DIR": str(bad_target)}
                bad_res = subprocess.run([str(deploy_sh)], env=bad_env, capture_output=True, text=True, check=False)
                self.assertNotEqual(bad_res.returncode, 0, f"Should reject target {bad_name}")
                self.assertFalse(bad_target.exists(), f"Should not write to {bad_name}")

    def test_phase1_skills_docs_and_project_code_cohesion(self) -> None:
        common = _load_script("sp_common_meta", "_sp_common.py")
        agents_path = PLUGIN_ROOT / "AGENTS.md"
        self.assertEqual(common.parse_project_code(agents_path), ("SP", None))
        agents_bytes = agents_path.read_bytes()
        self.assertLessEqual(len(agents_bytes), 8192, f"AGENTS.md too big: {len(agents_bytes)} B")
        agents_txt = agents_bytes.decode("utf-8")
        self.assertFalse(agents_txt.lstrip().startswith("---"))
        self.assertIn("scripts/deploy-local.sh", agents_txt)
        radar = _load_script("sp_radar_meta", "_sp_radar.py")
        self.assertEqual(
            radar.parse_local_deploy(agents_path),
            {
                "cmd": "scripts/deploy-local.sh",
                "target": "~/.gemini/config/plugins/spec-pipeline",
                "mode": "dir",
                "pairs": [],
            },
        )

        discover_txt = (PLUGIN_ROOT / "skills" / "sp-discover" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Project-Code:", discover_txt)
        self.assertIn('Model="flash"', discover_txt)
        self.assertIn("<= 25 read_file", discover_txt)

        update_txt = (PLUGIN_ROOT / "skills" / "sp-update" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("--mode eval", "--check-models", "--portfolio"):
            self.assertIn(needle, update_txt, f"skills/sp-update/SKILL.md missing {needle}")

        ship_txt = (PLUGIN_ROOT / "skills" / "sp-ship" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("Local-Deploy:", "--check", "SYNCED", "DRIFT(N)", "Installed:", "SEC-005"):
            self.assertIn(needle, ship_txt, f"skills/sp-ship/SKILL.md missing {needle}")

        required_doc_terms = (
            "limits.modelRegistry",
            "200K",
            "--fetch",
            "badge",
            "--check-models",
            "--portfolio",
            "guard-state-*.json",
            "scripts/deploy-local.sh",
            "Local-Deploy:",
            "--check",
            "--rollback",
            ".deploy-meta.json",
            "uchg",
            "Installed",
            "NEW CHAT",
            "CONTINUE",
            "<CODE>_<KEY>",
            "<code_lc>-<service>",
            "[<CODE>] <Event>",
            "<code_lc>_<env>_<date>",
        )
        for rel in ("README.md", "docs/GUIDE.md"):
            txt = (PLUGIN_ROOT / rel).read_text(encoding="utf-8")
            for needle in required_doc_terms:
                self.assertIn(needle, txt, f"{rel} missing Phase 1 term: {needle}")
            self.assertNotIn("120K - 249K", txt, f"{rel} retains stale soft threshold 120K - 249K")
            self.assertNotIn("250K - 399K", txt, f"{rel} retains stale HIGH threshold 250K - 399K")

        guide_txt = (PLUGIN_ROOT / "docs" / "GUIDE.md").read_text(encoding="utf-8")
        self.assertIn("<src>:<dest>", guide_txt)
        spec_bytes = (PLUGIN_ROOT / "docs" / "SPEC.md").read_bytes()
        self.assertLessEqual(len(spec_bytes), 20480, f"docs/SPEC.md exceeds 20 KB: {len(spec_bytes)} B")
        spec_txt = spec_bytes.decode("utf-8")
        for needle in ("BR-024", "BR-025", "Local-Deploy:", ".deploy-meta.json", "uchg"):
            self.assertIn(needle, spec_txt, f"docs/SPEC.md missing {needle}")
        dec_bytes = (PLUGIN_ROOT / "docs" / "DECISIONS.md").read_bytes()
        self.assertLessEqual(len(dec_bytes), 8192, f"docs/DECISIONS.md exceeds 8 KB: {len(dec_bytes)} B")
        dec_txt = dec_bytes.decode("utf-8")
        for needle in ("ADR-012", "BR-024", "BR-025"):
            self.assertIn(needle, dec_txt, f"docs/DECISIONS.md missing {needle}")


class WaveGuardsTests(unittest.TestCase):
    def test_lock_exclusive_and_stale(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            ok, _ = waves.acquire_run_lock(repo)
            self.assertTrue(ok)
            ok_same, detail_same = waves.acquire_run_lock(repo)
            self.assertFalse(ok_same, detail_same)
            lp = waves.lock_path(repo)
            lp.write_text(json.dumps({"pid": os.getppid(), "ts": 9e12}), encoding="utf-8")
            ok2, detail = waves.acquire_run_lock(repo)
            self.assertFalse(ok2, detail)
            lp.write_text(json.dumps({"pid": 2**22 + 12345, "ts": 1.0}), encoding="utf-8")
            ok3, _ = waves.acquire_run_lock(repo)
            self.assertTrue(ok3)
            waves.release_run_lock(repo)
            self.assertFalse(lp.exists())

    def test_count_stage_files(self) -> None:
        body = "Edit `src/a.ts`, src/b.vue and tests/a.test.ts; update docs/PLAN.md and AGENTS.md, src/a.ts again."
        self.assertEqual(waves.count_stage_files(body), ["src/a.ts", "src/b.vue"])
        body2 = "Read package.json, tsconfig.app.json, spec.html and src/z.ts.\nTarget files:\n- src/a.ts\n- src/b.ts\n- tests/unit/a.test.ts\n\nNotes: see src/other.ts"
        self.assertEqual(waves.count_stage_files(body2), ["src/a.ts", "src/b.ts"])
        self.assertEqual(waves.count_stage_files("Read package.json and src/z.ts"), ["src/z.ts"])

    def test_context_pack_points_to_hits(self) -> None:
        from _sp_context import build_context_pack, extract_keywords

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "mod.ts").write_text("a\nb\nexport function useWidgetState() {}\n", encoding="utf-8")
            text = "Change `useWidgetState` in `src/mod.ts` and add `missingThingHere`."
            self.assertIn("useWidgetState", extract_keywords(text))
            pack = build_context_pack(repo, text)
            self.assertIn("src/mod.ts", pack)
            self.assertRegex(pack, r"DEF(\[\w+\])? src/mod\.ts:")
            self.assertIn("missingThingHere`: 0 hits", pack)

    def test_context_pack_ranks_definition_above_docs_and_tests(self) -> None:
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for d in ("docs", "src", "tests"):
                (repo / d).mkdir()
            (repo / "docs" / "a.md").write_text("see FooBarThing here\n" * 3, encoding="utf-8")
            (repo / "tests" / "x.test.ts").write_text("FooBarThing()\n", encoding="utf-8")
            (repo / "src" / "impl.ts").write_text("\n\nexport function FooBarThing() {}\n", encoding="utf-8")
            (repo / "src" / "use.ts").write_text("FooBarThing()\n", encoding="utf-8")
            pack = build_context_pack(repo, "`FooBarThing` and `fooBarOther`")
            line = next(ln for ln in pack.splitlines() if "`FooBarThing`" in ln)
            self.assertRegex(line, r"DEF(\[\w+\])? src/impl\.ts:")
            self.assertIn("used in src/use.ts", line)
            self.assertIn("src 2, tests 1, docs 3", line)
            self.assertLess(line.index("DEF"), line.index("used in"))

    def test_stage_prompt_has_budget_and_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ]", "body": "Touch `src/x.ts`."}
            prompt = waves.build_stage_prompt(stage, repo, "docs/PLAN.md", [], [])
            self.assertIn("Stage-1", prompt)
            self.assertIn("Context Pack", prompt)
            worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
            self.assertIn("<= 25", worker_md)
            self.assertIn(waves.BUDGET_PREFIX, worker_md)

    def test_multi_language_definitions_and_test_classification(self) -> None:
        from _sp_context import _is_definition, _kind

        self.assertTrue(_is_definition("renderInvoice", "    public static function renderInvoice(array $a): string"))
        self.assertTrue(_is_definition("InvoiceService", "final class InvoiceService extends Base"))
        self.assertTrue(_is_definition("parse_row", "async def parse_row(raw: str) -> Row:"))
        self.assertTrue(_is_definition("HandleRequest", "func HandleRequest(w http.ResponseWriter) {"))
        self.assertTrue(_is_definition("MAX_ROWS", "MAX_ROWS = 500"))
        self.assertFalse(_is_definition("renderInvoice", "// calls renderInvoice(x)"))
        self.assertEqual(_kind("tests/Feature/InvoiceTest.php"), "tests")
        self.assertEqual(_kind("app/test_helpers.py"), "tests")
        self.assertEqual(_kind("pkg/store_test.go"), "tests")
        self.assertEqual(_kind("app/Services/InvoiceService.php"), "src")

    def test_repomap_ranks_focus_and_references(self) -> None:
        from _sp_repomap import build_repomap

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app").mkdir()
            (repo / "app" / "core.py").write_text("def compute_totals(x):\n    return x\n\nclass Ledger:\n    pass\n", encoding="utf-8")
            (repo / "app" / "a.py").write_text("from core import compute_totals\ncompute_totals(1)\n", encoding="utf-8")
            (repo / "app" / "b.py").write_text("from core import compute_totals\ncompute_totals(2)\ndef lonely_func(): pass\n", encoding="utf-8")
            (repo / "app" / "View.vue").write_text("<script>\nexport function useView() {}\n</script>\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_core.py").write_text("def test_x(): pass\n", encoding="utf-8")
            out = build_repomap(repo, focus_paths=["app/b.py"])
            lines = out.splitlines()
            self.assertIn("compute_totals", out)
            self.assertIn("app/View.vue", out)
            self.assertNotIn("test_core", out)
            self.assertTrue(lines[1].startswith("app/b.py"), out)

    def test_gate_detection_composer_and_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "composer.json").write_text(json.dumps({"scripts": {"test": "phpunit", "analyse": "phpstan"}}), encoding="utf-8")
            (repo / "tests").mkdir()
            with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/composer" if n == "composer" else None):
                info = waves.detect_gate_commands(repo)
            self.assertIn("composer run analyse --no-interaction", info["full"])
            self.assertIn("composer run test --no-interaction", info["full"])
            self.assertEqual(info["fast"], ["composer run test --no-interaction"])
            self.assertFalse(any("unittest" in c for c in info["full"]))

    def test_strict_models_and_parallel_wave_batching(self) -> None:
        runner_path = PLUGIN_ROOT / "scripts" / "sp-wave-runner.py"
        code = compile(runner_path.read_text(encoding="utf-8"), str(runner_path), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)

        def _exec_runner(run_args: dict, agent_fn, parallel_fn=None) -> tuple[dict, list[str]]:
            logs: list[str] = []
            ns = {
                "__name__": "sp_wave_runner_batch_test",
                "args": {"plugin_root": str(PLUGIN_ROOT), **run_args},
                "WORKSPACES": [],
                "log": logs.append,
                "phase": lambda *_a, **_k: None,
                "agent": agent_fn,
            }
            if parallel_fn is not None:
                ns["parallel"] = parallel_fn
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                asyncio.run(eval(code, ns))
            return json.loads(buf.getvalue()), logs

        # 1. Fail fast on empty/legacy/unknown limits.models without silent flash/pro fallback
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            for label, override in (
                ("empty_worker", {"limits": {"models": {"worker": "   ", "retry": "Gemini Neon (High)", "sync": "Gemini Helium (Medium)"}}}),
                ("legacy_flash", {"limits": {"models": {"worker": "flash", "retry": "Gemini Neon (High)", "sync": "Gemini Helium (Medium)"}}}),
                ("unknown_model", {"limits": {"models": {"worker": "bogus-model-99", "retry": "Gemini Neon (High)", "sync": "Gemini Helium (Medium)"}}}),
                ("non_dict_models", {"limits": {"models": "invalid"}}),
                ("empty_registry_names", {"limits": {"modelRegistry": {"validDisplayNames": []}}}),
                ("non_dict_registry", {"limits": {"modelRegistry": "invalid"}}),
                ("empty_registry_map", {"limits": {"modelRegistry": {"handoffSlugMap": {}}}}),
            ):
                dd = Path(td) / label
                dd.mkdir()
                (dd / "guard-policy.json").write_text(json.dumps(override), encoding="utf-8")
                called = False

                async def _never(*_a, **_kw):
                    nonlocal called
                    called = True
                    return {"status": "done", "summary": "x", "blocker": "", "changed_files": []}

                rep, _ = _exec_runner(
                    {"repo_root": str(repo), "data_dir": str(dd), "gate_full": ["true"], "run_final_sync": False},
                    _never,
                )
                self.assertEqual(rep["haltedReason"], "invalid_model_config", label)
                self.assertIn("limits.model", rep["haltedDetail"], label)
                self.assertNotIn("flash", rep["completed"])
                self.assertFalse(called, label)

            # Explicit legacy arg also fails fast mentioning limits.models
            rep_arg, _ = _exec_runner(
                {"repo_root": str(repo), "worker_model": "pro", "gate_full": ["true"], "run_final_sync": False},
                _make_agent(repo, [], []),
            )
            self.assertEqual(rep_arg["haltedReason"], "invalid_model_config")
            self.assertIn("limits.models", rep_arg["haltedDetail"])

        # 2. parse_plan_stages + group_stage_batches: disjoint batch vs overlap vs non-safe vs fenced Parallel: safe
        with tempfile.TemporaryDirectory() as td:
            plan_text = (
                "# Plan\n\n"
                "## Stage-1 [ ] A\nParallel: safe\nTarget files:\n- `src/a.py`\n- `tests/test_a.py`\n\n"
                "## Stage-2 [ ] B\nParallel: safe\nTarget files:\n- `src/b.py`\n- `tests/test_b.py`\n\n"
                "## Stage-3 [ ] C\nParallel: safe\nTarget files:\n- `src/c.py`\n- `tests/test_b.py`\n\n"
                "## Stage-4 [ ] D\n```md\nParallel: safe\n```\nTarget files:\n- `src/d.py`\n"
            )
            plan = Path(td) / "PLAN.md"
            plan.write_text(plan_text, encoding="utf-8")
            parsed = waves.parse_plan_stages(plan)
            self.assertEqual([s["parallelSafe"] for s in parsed], [True, True, True, False])
            self.assertEqual(parsed[0]["targetFiles"], ["src/a.py", "tests/test_a.py"])

            # Load only helper functions (without executing await run_waves())
            from typing import Any
            tree = ast.parse(runner_path.read_text(encoding="utf-8"), filename=str(runner_path))
            fn_nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "group_stage_batches"]
            fn_ns: dict[str, Any] = {"Any": Any}
            exec(compile(ast.Module(body=fn_nodes, type_ignores=[]), str(runner_path), "exec"), fn_ns)
            batches = fn_ns["group_stage_batches"](parsed)
            self.assertEqual([[s["id"] for s in b] for b in batches], [["Stage-1", "Stage-2"], ["Stage-3"], ["Stage-4"]])

            # F-02: Parallel: safe stages missing Target files: must NOT pull prose paths and must stay sequential
            prose_plan = Path(td) / "PROSE_PLAN.md"
            prose_plan.write_text(
                "# Plan\n\n"
                "## Stage-1 [ ] A\nParallel: safe\nMentions `docs/SPEC.md` and `src/a.py` in prose.\n\n"
                "## Stage-2 [ ] B\nParallel: safe\nMentions `src/b.py` in prose.\n",
                encoding="utf-8",
            )
            prose_parsed = waves.parse_plan_stages(prose_plan)
            self.assertEqual([s["targetFiles"] for s in prose_parsed], [[], []])
            prose_batches = fn_ns["group_stage_batches"](prose_parsed)
            self.assertEqual([[s["id"] for s in b] for b in prose_batches], [["Stage-1"], ["Stage-2"]])

        # 3. End-to-end concurrent batch runs in workspace="share" via parallel() and runs Gate-Full ONCE before marking [x]
        with tempfile.TemporaryDirectory() as td:
            plan_par = (
                "# Plan\n\n"
                "## Stage-1 [ ] One\nParallel: safe\nTarget files:\n- `src/a.py`\n\n"
                "## Stage-2 [ ] Two\nParallel: safe\nTarget files:\n- `src/b.py`\n\n"
                "## Stage-3 [ ] Three\nTarget files:\n- `src/c.py`\n"
            )
            repo = _init_feature_repo(td, plan=plan_par)
            seen_workspaces: list[tuple[str, str]] = []
            parallel_calls: list[list[str]] = []
            gate_calls = {"n": 0}

            async def _par(items, fn):
                parallel_calls.append([s["id"] for s in items])
                return list(await asyncio.gather(*(fn(s) for s in items)))

            async def _par_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                seen_workspaces.append((role, workspace))
                self.assertEqual(model, "Gemini Helium (High)")
                rel = {"Wave Stage-1": "src/a.py", "Wave Stage-2": "src/b.py", "Wave Stage-3": "src/c.py"}[role]
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text("x = 1\n", encoding="utf-8")
                return {"status": "done", "summary": f"done {rel}", "blocker": "", "changed_files": [rel]}

            def _fake_gate(_repo, _plugin, _cmds, timeout_sec=120):
                gate_calls["n"] += 1
                # Before gate passes, Stage-1 and Stage-2 must NOT yet be marked [x]
                if gate_calls["n"] == 1:
                    self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
                    self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-2"))
                return {"passed": True, "failedCmd": None, "failedSegment": "", "results": [{"cmd": "true", "exitCode": 0, "passed": True, "elapsedSec": 0.01}], "errorTail": ""}

            with mock.patch.object(waves, "run_deterministic_gate", side_effect=_fake_gate):
                rep, _ = _exec_runner(
                    {"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True},
                    _par_agent,
                    parallel_fn=_par,
                )
            self.assertIsNone(rep["haltedReason"], rep)
            self.assertEqual(parallel_calls, [["Stage-1", "Stage-2"]])
            self.assertEqual(dict(seen_workspaces), {"Wave Stage-1": "share", "Wave Stage-2": "share", "Wave Stage-3": "inherit"})
            self.assertEqual(gate_calls["n"], 2)  # 1x for Stage-1+Stage-2 batch, 1x for Stage-3
            self.assertEqual(rep["completed"], ["Stage-1", "Stage-2", "Stage-3"])

        # 4. Failing batch gate leaves all stages in the batch unchecked [ ]
        with tempfile.TemporaryDirectory() as td:
            plan_fail = (
                "# Plan\n\n"
                "## Stage-1 [ ] One\nParallel: safe\nTarget files:\n- `src/a.py`\n\n"
                "## Stage-2 [ ] Two\nParallel: safe\nTarget files:\n- `src/b.py`\n"
            )
            repo = _init_feature_repo(td, plan=plan_fail)

            async def _fail_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": []}

            def _fail_gate(_repo, _plugin, _cmds, timeout_sec=120):
                return {"passed": False, "failedCmd": "pytest", "failedSegment": "pytest", "results": [{"cmd": "pytest", "exitCode": 1, "passed": False, "elapsedSec": 0.01}], "errorTail": "boom"}

            with mock.patch.object(waves, "run_deterministic_gate", side_effect=_fail_gate):
                rep_f, _ = _exec_runner(
                    {"repo_root": str(repo), "max_retries": 0, "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True},
                    _fail_agent,
                )
            self.assertEqual(rep_f["haltedReason"], "Stage-1+Stage-2_gate_failed")
            self.assertEqual(rep_f["completed"], [])
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-2"))


def _git(repo: Path, *argv: str) -> None:
    subprocess.run(["git", "-C", str(repo), *argv], capture_output=True, text=True, timeout=15, check=True)


def _make_ignore_repo(td: str) -> Path:
    repo = Path(td)
    _git(repo, "init", "-q")
    (repo / "src").mkdir()
    (repo / "custom_cache").mkdir()
    (repo / "src" / "app.ts").write_text("export function VisibleFn() {}\n// @spec BR-001\n", encoding="utf-8")
    (repo / "custom_cache" / "ignored_sym.ts").write_text("export function IgnoredSecretFn() {}\n// @spec BR-999\n", encoding="utf-8")
    (repo / ".gitignore").write_text("custom_cache/\n", encoding="utf-8")
    return repo


class PromptOwnershipAndDiscoveryTests(unittest.TestCase):
    def test_prompts_never_ask_worker_to_mark_plan(self) -> None:
        import inspect

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ] X", "body": "Touch `src/x.ts`."}
            prompts = (
                waves.build_stage_prompt(stage, repo, "docs/PLAN.md", ["t"], ["g"]),
                waves.build_continue_prompt(stage, repo, "docs/PLAN.md", "BUDGET: rest", ["t"]),
                waves.build_retry_prompt(stage, repo, "docs/PLAN.md", "g", "boom"),
            )
            for pr in prompts:
                self.assertNotIn("as `[x]`", pr)
                self.assertNotIn("Mark `", pr)
        self.assertNotIn("plan_checked", inspect.signature(waves.build_retry_prompt).parameters)
        worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("Do NOT edit `docs/PLAN.md`", worker_md)
        self.assertIn("never open `docs/PLAN.md`", worker_md)
        self.assertNotIn("Mark `## Stage-N`", worker_md)

    def test_runner_marks_done_only_after_gate_passes(self) -> None:
        src = (PLUGIN_ROOT / "scripts" / "sp-wave-runner.py").read_text(encoding="utf-8")
        self.assertIn("while not gate_res[\"passed\"] and attempt < max_retries:", src)
        self.assertNotIn("not marked_done", src)
        self.assertNotIn("markedDone", src)
        gate_ret = src.index('return gate_res, fix_res_last, f"{label}_gate_failed"')
        batch_gate = src.index("await _run_gate_with_retries(batch_label, retry_stage)")
        batch_halt = src.index("if halted_reason:\n            log(f\"HALT {batch_label}: {halted_detail}\")\n            break", batch_gate)
        self.assertEqual(src.count("waves.mark_stage_done("), 1)
        mark_idx = src.index("waves.mark_stage_done(")
        self.assertGreater(mark_idx, gate_ret)
        self.assertGreater(mark_idx, batch_halt)
        self.assertIn("_plan_mark_failed", src)
        self.assertIn("disabling auto WIP commits", src)

    def test_gitignore_respected_everywhere(self) -> None:
        from _sp_common import list_repo_files
        from _sp_context import build_context_pack
        from _sp_repomap import build_repomap
        from _sp_symbols import ctags_bin, load_tags

        with tempfile.TemporaryDirectory() as td:
            repo = _make_ignore_repo(td)
            files = list_repo_files(repo)
            self.assertIn("src/app.ts", files)
            self.assertNotIn("custom_cache/ignored_sym.ts", files)
            pack = build_context_pack(repo, "`VisibleFn` and `IgnoredSecretFn`")
            self.assertIn("src/app.ts", pack)
            self.assertNotIn("custom_cache", pack)
            self.assertIn("IgnoredSecretFn`: 0 hits", pack)
            rmap = build_repomap(repo)
            self.assertIn("src/app.ts", rmap)
            self.assertNotIn("custom_cache", rmap)
            if ctags_bin():
                tags = load_tags(repo)
                self.assertTrue(any(t["path"] == "src/app.ts" for t in tags))
                self.assertFalse(any("custom_cache" in t["path"] for t in tags))
            res = run_script("sp-audit-prep.py", ["anchors", str(repo), "--json"])
            self.assertEqual(res.returncode, 0, res.stderr)
            anchors = json.loads(res.stdout)["anchors"]
            self.assertIn("BR-001", anchors)
            self.assertNotIn("BR-999", anchors)

    def test_compact_bulleted_stage_counts_only_target_block(self) -> None:
        body = "- **Target files & Spec IDs:** src/a.ts\n- **Gate:** run tests, ignore src/unrelated.ts"
        self.assertEqual(waves.count_stage_files(body), ["src/a.ts"])
        body2 = "- Target files (file:line) & Spec/ADR IDs:\n  - src/a.ts\n  - src/b.ts\n- Notes: src/c.ts"
        self.assertEqual(waves.count_stage_files(body2), ["src/a.ts", "src/b.ts"])

    def test_test_only_target_block_does_not_fall_back_to_prose(self) -> None:
        body = "Target files:\n- tests/unit/a.test.ts\n\nProse mentions src/prod.ts and src/other.ts."
        self.assertEqual(waves.count_stage_files(body), [])

    def test_plan_only_dirty_tree_is_not_unrelated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-q")
            (repo / "docs").mkdir()
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] X\n", encoding="utf-8")
            info = waves.inspect_git_state(repo)
            self.assertEqual(info["dirtyPaths"], ["docs/PLAN.md"])
            self.assertEqual(waves.unrelated_dirty_paths(info, "docs/PLAN.md"), [])
            (repo / "stray.ts").write_text("x\n", encoding="utf-8")
            info = waves.inspect_git_state(repo)
            self.assertEqual(waves.unrelated_dirty_paths(info, "docs/PLAN.md"), ["stray.ts"])

    def test_slash_skip_dir_excludes_var_cache(self) -> None:
        from _sp_common import list_repo_files
        from _sp_symbols import CTAGS_EXCLUDES

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for rel in ("var/cache/foo.php", "src/keep.php", "app/var/cache/bar.php"):
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text("<?php\n", encoding="utf-8")
            files = list_repo_files(repo, skip_dirs=set(CTAGS_EXCLUDES))
            self.assertEqual(files, ["src/keep.php"])

    def test_list_repo_files_defense_in_depth_without_git(self) -> None:
        from _sp_common import list_repo_files

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for rel in ("src/a.ts", "src/a.min.js", "yarn.lock", "node_modules/x/i.js", ".venv/l.py", "src/a.js.map", "db/x.sqlite3"):
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text("x\n", encoding="utf-8")
            self.assertEqual(list_repo_files(repo, is_git=False), ["src/a.ts"])
            self.assertEqual(list_repo_files(repo), ["src/a.ts"])

    def test_load_tags_empty_candidates_skips_ctags(self) -> None:
        from _sp_symbols import load_tags

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(load_tags(Path(td), files=[]), [])

    def test_continue_prompt_includes_context_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_ignore_repo(td)
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ] X", "body": "Edit `src/app.ts`."}
            pr = waves.build_continue_prompt(stage, repo, "docs/PLAN.md", "BUDGET: finish `VisibleFn` wiring", ["t"])
            self.assertIn("## Context Pack", pr)
            self.assertIn("VisibleFn", pr)

    def test_repomap_conditional_on_pack_quality(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_ignore_repo(td)
            clean = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ] X", "body": "Edit `src/app.ts` and `VisibleFn`."}
            pr = waves.build_stage_prompt(clean, repo, "docs/PLAN.md", [], [])
            self.assertIn("## Context Pack", pr)
            self.assertNotIn("## Repo Map", pr)
            missing = {"id": "Stage-2", "rawHeading": "## Stage-2 [ ]", "body": "Edit `src/app.ts` and `BrandNewThing`."}
            pr2 = waves.build_stage_prompt(missing, repo, "docs/PLAN.md", [], [])
            self.assertIn("BrandNewThing`: 0 hits", pr2)
            self.assertIn("## Repo Map", pr2)

    def test_readme_matches_scripts_and_defaults(self) -> None:
        readme = (PLUGIN_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("limits.models", readme)
        self.assertNotIn('worker_model="flash"', readme)
        self.assertNotIn('worker_model="inherit"', readme)
        names = sorted(p.name for p in (PLUGIN_ROOT / "scripts").glob("*.py"))
        self.assertIn(f"`{len(names)}` zero-dep Python scripts", readme)
        self.assertIn(f"Modules (`{len(names)}`)", readme)
        for n in names:
            self.assertIn(f"`{n}`", readme)

        guide = (PLUGIN_ROOT / "docs" / "GUIDE.md").read_text(encoding="utf-8")
        for needle in ("/schedule", "Orchestrator (Neon)", ".agents/plugins.json", "Project Allowlists"):
            self.assertIn(needle, guide, f"docs/GUIDE.md missing API-005 keyword: {needle}")
        self.assertNotIn('Model="flash"', guide)
        self.assertNotIn('Model="pro"', guide)


def _load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_exe(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(0o755)


FAKE_SCANNER = (
    "import json, os, sys\n"
    "log = os.environ.get('SP_FAKE_LOG')\n"
    "if log:\n"
    "    open(log, 'a').write(os.path.basename(sys.argv[0]) + ' ' + json.dumps(sys.argv[1:]) + '\\n')\n"
    "if '--report-path' in sys.argv:\n"
    "    open(sys.argv[sys.argv.index('--report-path') + 1], 'w').write('[]')\n"
    "print(json.dumps({'results': []}))\n"
)


def _run_runner(args: dict, agent_fn) -> tuple[dict, list[str]]:
    """Execute sp-wave-runner.py with mocked workflow globals (agent/log/phase/args/WORKSPACES)."""
    logs: list[str] = []
    runner = PLUGIN_ROOT / "scripts" / "sp-wave-runner.py"
    code = compile(runner.read_text(encoding="utf-8"), str(runner), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    ns = {
        "__name__": "sp_wave_runner_under_test",
        "args": {"plugin_root": str(PLUGIN_ROOT), **args},
        "WORKSPACES": [],
        "log": logs.append,
        "phase": lambda *_a, **_k: None,
        "agent": agent_fn,
    }
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        asyncio.run(eval(code, ns))
    return json.loads(buf.getvalue()), logs


def _make_agent(repo: Path, files: list[tuple[str, int]], roles: list[str]):
    async def agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
        roles.append(role)
        if role.startswith("Wave "):
            for rel, n_lines in files:
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text("const x = 1;\n" * n_lines, encoding="utf-8")
            return {"status": "done", "summary": "implemented", "blocker": "", "changed_files": [r for r, _ in files]}
        if role.startswith("Fix "):
            return {"status": "done", "summary": "fixed", "blocker": "", "changed_files": []}
        return "audit ok"

    return agent


PLAN_ONE = "# Plan\n\n## Stage-1 [ ] Build\nTarget files:\n- src/a.ts\n- src/b.ts\n"


def _init_feature_repo(td: str, plan: str = PLAN_ONE) -> Path:
    repo = Path(td)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "docs").mkdir()
    (repo / "docs" / "PLAN.md").write_text(plan, encoding="utf-8")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "checkout", "-q", "-b", "feature/demo")
    return repo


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


def _fake_bin_dir(td: str) -> Path:
    """Isolated PATH directory that still resolves `#!/usr/bin/env python3` shebangs."""
    bindir = Path(td) / "bin"
    bindir.mkdir(exist_ok=True)
    if not (bindir / "python3").exists():
        (bindir / "python3").symlink_to(sys.executable)
    return bindir


def _logging_exe(path: Path, log: Path, extra: str = "") -> None:
    _write_exe(path, f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n{extra}")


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


def _semgrep_rule_structure(test: unittest.TestCase, text: str) -> list[dict]:
    """Deterministic, stdlib-only structural check of the semgrep rules YAML (indentation + required keys)."""
    rules: list[dict] = []
    cur: dict | None = None
    seen_root = False
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        test.assertNotIn("\t", line, f"line {n}: tab indentation")
        indent = len(line) - len(line.lstrip(" "))
        test.assertEqual(indent % 2, 0, f"line {n}: odd indentation {line!r}")
        if line == "rules:":
            seen_root = True
            continue
        test.assertTrue(seen_root, f"line {n}: content before `rules:`")
        m_id = re.match(r"^  - id: (\S+)$", line)
        if m_id:
            cur = {"id": m_id.group(1), "keys": {}, "line": n}
            rules.append(cur)
            continue
        m_key = re.match(r"^    ([A-Za-z][\w-]*):(?: (.*))?$", line)
        if m_key:
            test.assertIsNotNone(cur, f"line {n}: key outside a rule")
            cur["keys"][m_key.group(1)] = (m_key.group(2) or "").strip()
            continue
        test.assertGreaterEqual(indent, 6, f"line {n}: mis-indented nested content {line!r}")
        test.assertIsNotNone(cur, f"line {n}: nested content outside a rule")
    return rules


class Stage3GuardVerifyAndRulesTests(unittest.TestCase):
    def _guard(
        self, event: str, data_dir: Path, tool: str, args: dict, error: str = "", workspaces: list[str] | None = None
    ) -> dict:
        payload = {
            "hookEventName": event,
            "conversationId": "s3",
            "lastUserInput": "fix a.py",
            "workspacePaths": workspaces or [],
            "toolCall": {"name": tool, "args": args},
        }
        if error:
            payload["error"] = error
        proc = run_script(
            "sp-guard.py", [], stdin_data=json.dumps(payload),
            env={"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(data_dir)},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_edit_failures_block_write_and_successful_read_restores_access(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"

            def pre(tool: str, path: str) -> str:
                return self._guard("PreToolUse", dd, tool, {"Path": path}).get("decision", "")

            for _ in range(2):
                self._guard("PostToolUse", dd, "edit_file", {"Path": "a.py"}, error="target not found")
            self.assertEqual(pre("edit_file", "a.py"), "deny")
            self.assertEqual(pre("write_file", "a.py"), "deny", "write_file must not bypass an edit_file stop-loss")
            self.assertEqual(pre("write_file", "./a.py"), "deny")
            self.assertEqual(pre("edit_file", "b.py"), "allow")

            self._guard("PostToolUse", dd, "read_file", {"Path": "a.py"}, error="cannot read")
            self.assertEqual(pre("edit_file", "a.py"), "deny", "a failed read is not a diagnostic")
            self._guard("PostToolUse", dd, "read_file", {"Path": "b.py"})
            self.assertEqual(pre("edit_file", "a.py"), "deny", "reading another file must not unblock a.py")

            self._guard("PostToolUse", dd, "read_file", {"Path": "a.py"})
            self.assertEqual(pre("edit_file", "a.py"), "allow")
            self.assertEqual(pre("write_file", "a.py"), "allow")

    def test_relative_and_absolute_paths_share_one_stop_loss_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "repo"
            (ws / "src").mkdir(parents=True)
            wss = [str(ws)]
            rel, abs_p = "src/a.py", str(ws / "src" / "a.py")

            def pre(tool: str, args: dict) -> str:
                return self._guard("PreToolUse", dd, tool, args, workspaces=wss).get("decision", "")

            for _ in range(2):
                self._guard("PostToolUse", dd, "edit_file", {"Path": rel}, error="target not found", workspaces=wss)
            self.assertEqual(pre("edit_file", {"Path": rel}), "deny")
            self.assertEqual(pre("write_file", {"AbsolutePath": abs_p}), "deny", "absolute write must hit relative edit stop-loss")
            self.assertEqual(pre("write_file", {"AbsolutePath": str(ws / "src" / "b.py")}), "allow")

            self._guard("PostToolUse", dd, "read_file", {"AbsolutePath": abs_p}, workspaces=wss)
            self.assertEqual(pre("edit_file", {"Path": rel}), "allow")
            self.assertEqual(pre("write_file", {"AbsolutePath": abs_p}), "allow")

    def test_target_key_normalizes_workspace_paths(self) -> None:
        guard = _load_script("sp_guard_key", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "repo"
            ws.mkdir()
            wss = [str(ws)]
            for tool in ("edit_file", "write_file", "read_file"):
                self.assertEqual(guard._target_key(tool, {"Path": "src/a.py"}, wss), "file:src/a.py")
                self.assertEqual(guard._target_key(tool, {"AbsolutePath": str(ws / "src" / "a.py")}, wss), "file:src/a.py")
            self.assertEqual(guard._target_key("edit_file", {"Path": "./src/a.py"}), "file:src/a.py")
            self.assertEqual(guard._target_key("edit_file", {"Path": "/elsewhere/x.py"}, wss), "file:/elsewhere/x.py")
            self.assertEqual(guard._target_key("edit_file", {}, wss), "file:<empty>")

    def test_blueprint_skill_monotonic_ids_include_sec(self) -> None:
        text = (PLUGIN_ROOT / "skills" / "sp-blueprint" / "SKILL.md").read_text(encoding="utf-8")
        self.assertRegex(text, r"monotonic IDs \(`BR`, `UI`, `DB`, `API`, `INV`, `NG`, `SEC`\)")

    def test_successful_read_resets_global_failure_streak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            for idx in range(6):
                self._guard("PostToolUse", dd, "edit_file", {"Path": f"f{idx}.py"}, error="target not found")
            self.assertEqual(self._guard("PreToolUse", dd, "edit_file", {"Path": "new.py"}).get("decision"), "deny")
            self._guard("PostToolUse", dd, "read_file", {"Path": "f0.py"})
            self.assertEqual(self._guard("PreToolUse", dd, "edit_file", {"Path": "new.py"}).get("decision"), "allow")

    def test_hooks_json_matchers_cover_only_handled_tools(self) -> None:
        hooks = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))["sp-governor"]
        self.assertEqual(hooks["PreToolUse"][0]["matcher"], "run_command|edit_file|write_file|read_file|swarm")
        self.assertEqual(hooks["PostToolUse"][0]["matcher"], "run_command|edit_file|write_file|read_file")
        for event in ("PreToolUse", "PostToolUse"):
            self.assertNotIn("invoke_subagent", hooks[event][0]["matcher"])
            self.assertNotIn("run_workflow", hooks[event][0]["matcher"])

    def test_verify_accepts_sec_ids_definitions_and_references(self) -> None:
        verify = _load_script("sp_verify_sec", "sp-verify.py")
        for row in ("- **SEC-001** — No innerHTML sinks.", "### SEC-002 Secrets", "| SEC-003 | Rule |"):
            self.assertIsNotNone(verify.SPEC_DEF_RE.match(row), row)
        self.assertEqual(verify.SINGLE_ID_RE.search("see SEC-12").group(1), "SEC")
        self.assertEqual(verify.RANGE_RE.search("SEC-001..003").group(1), "SEC")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "docs" / "SPEC.md").write_text("# Spec\n\n- **SEC-001** — No eval sinks. **Acceptance:** lint rule passes.\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Harden\nCovers SEC-001.\n", encoding="utf-8")
            ok = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("Spec=1", ok.stdout)
            self.assertIn("BrokenRefs=0", ok.stdout)
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Harden\nCovers SEC-001 and SEC-099.\n", encoding="utf-8")
            bad = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("undefined Spec ID reference SEC-099", bad.stdout)
            self.assertNotIn("SEC-001 and", bad.stdout.replace("SEC-099", ""))

    def test_semgrep_rules_structure_and_optional_cli_validation(self) -> None:
        rules_path = PLUGIN_ROOT / "config" / "semgrep-rules.yml"
        rules = _semgrep_rule_structure(self, rules_path.read_text(encoding="utf-8"))
        ids = [r["id"] for r in rules]
        self.assertEqual(
            ids,
            [
                "sp-ts-empty-catch", "sp-ts-unhandled-void-member-call", "sp-ts-dynamic-eval", "sp-ts-dom-xss-sink",
                "sp-ts-react-xss", "sp-py-swallowed-except", "sp-py-unsafe-exec", "sp-php-debug-dump", "sp-php-unsafe-exec",
            ],
        )
        for r in rules:
            keys = r["keys"]
            self.assertTrue(r["id"].startswith("sp-"), r["id"])
            self.assertIn(keys.get("severity"), {"ERROR", "WARNING", "INFO"}, r["id"])
            for req in ("languages", "message"):
                self.assertIn(req, keys, f"{r['id']} missing {req}")
            self.assertTrue({"pattern", "patterns", "pattern-either"} & set(keys), f"{r['id']} has no pattern")
        import shutil

        exe = shutil.which("semgrep")
        if not exe:
            return
        with tempfile.TemporaryDirectory() as home:
            env = {**os.environ, "HOME": home, "XDG_CONFIG_HOME": home, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
            try:
                proc = subprocess.run(
                    [exe, "--validate", "--config", str(rules_path), "--metrics=off"],
                    capture_output=True, text=True, timeout=25, env=env, check=False,
                )
            except subprocess.TimeoutExpired:
                self.skipTest("semgrep --validate timed out (offline/sandboxed host)")
            out = proc.stdout + proc.stderr
            if proc.returncode != 0 and re.search(r"semgrep\.dev|NameResolutionError|ConnectionError", out):
                self.skipTest("semgrep --validate needs network for rule-lint metadata (offline host)")
            self.assertEqual(proc.returncode, 0, out[-1500:])


class Stage3GuardVerifierHardeningTests(unittest.TestCase):
    def test_git_checkout_pathspec_dot_blocked_but_branch_switching_allowed(self) -> None:
        guard = _load_script("sp_guard_s3", "sp-guard.py")
        for cmd in (
            "git checkout .",
            "git checkout HEAD .",
            "git checkout main .",
            "git -C repo checkout origin/main .",
            "git checkout ./",
            "git checkout -- .",
            "git checkout -f feat/x",
            "bash -c 'git checkout HEAD .'",
            "git status && git checkout .",
        ):
            self.assertIsNotNone(guard.detect_destructive_git(cmd), cmd)
        self.assertEqual(guard.detect_destructive_git("git checkout HEAD ."), "git checkout .")
        for cmd in (
            "git checkout feat/x",
            "git checkout -b feat/x",
            "git checkout -B feat/x origin/main",
            "git checkout main",
            "git checkout --track origin/feat",
            "git switch feat/x",
            "git checkout feat/x.y",
            "ls .",
        ):
            self.assertIsNone(guard.detect_destructive_git(cmd), cmd)

    def test_dirty_write_resets_on_new_prompt_but_not_within_turn(self) -> None:
        guard = _load_script("sp_guard_s3_state", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_text(json.dumps({
                "consecutiveFailures": 2, "failedTargets": {"file:a.py": 2}, "dirtyWrite": True, "lastUserInput": "fix a",
            }), encoding="utf-8")
            same = guard.load_state(path, "fix a")
            self.assertTrue(same["dirtyWrite"])
            self.assertEqual(same["consecutiveFailures"], 2)
            fresh = guard.load_state(path, "unrelated read-only question")
            self.assertFalse(fresh["dirtyWrite"])
            self.assertEqual((fresh["consecutiveFailures"], fresh["failedTargets"]), (0, {}))

    def test_guard_fails_open_on_internal_error(self) -> None:
        guard = _load_script("sp_guard_s3_open", "sp-guard.py")
        buf = io.StringIO()
        with mock.patch.object(guard, "_main", side_effect=RuntimeError("boom")), contextlib.redirect_stdout(buf):
            self.assertEqual(guard.main(), 0)
        self.assertEqual(json.loads(buf.getvalue()), {"decision": "allow"})

    def test_hooks_json_resolves_scripts_relative_to_plugin_dir(self) -> None:
        """Antigravity runs hook commands via `sh -c` with cwd = the directory containing hooks.json and exports
        `PLUGIN_ROOT`/`PLUGIN_DATA` as env vars only (not substituted into `command`; docs/hooks.md, Hook Handler Fields).
        So a `./scripts/...` relative path is the portable form: no hardcoded user path, no `$PLUGIN_ROOT` expansion needed."""
        hooks = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))
        commands: list[tuple[str, dict]] = []

        def walk(node: object) -> None:
            if isinstance(node, dict):
                if "command" in node:
                    commands.append((str(node["command"]), node))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(hooks)
        self.assertGreaterEqual(len(commands), 3)
        env = {k: v for k, v in os.environ.items() if k not in ("PLUGIN_ROOT", "PLUGIN_DATA")}
        for cmd, node in commands:
            self.assertRegex(cmd, r"^python3 -B \./scripts/[\w.-]+\.py$")
            self.assertNotIn("/Users/", cmd)
            self.assertTrue((PLUGIN_ROOT / cmd.split()[-1]).is_file(), cmd)
            self.assertLessEqual(int(node.get("timeout", 30)), 20)
            proc = subprocess.run(cmd, shell=True, cwd=str(PLUGIN_ROOT), input="", capture_output=True, text=True, timeout=15, env=env, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), {"decision": "allow"})

    def test_spec_html_ssot_validates_broken_refs_in_plan_and_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "spec.html").write_text(
                '<script>window.SPEC = { items: [{ id: "BR-001" }, { id: "UI-002" }, { id: "SEC-003" }] };</script>\n'
                "<p>Range BR-010..BR-012 covered.</p>\n",
                encoding="utf-8",
            )
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Build BR-001, BR-011 and BR-777\n", encoding="utf-8")
            (repo / "docs" / "DECISIONS.md").write_text(
                "| ID | Decision |\n|---|---|\n| ADR-001 | Uses UI-002 and NG-050 |\n", encoding="utf-8"
            )
            (repo / "AGENTS.md").write_text("# Agents\nSee BR-999 later.\n", encoding="utf-8")
            proc = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("docs/PLAN.md:1 undefined Spec ID reference BR-777", proc.stdout)
            self.assertIn("docs/DECISIONS.md:3 undefined Spec ID reference NG-050", proc.stdout)
            self.assertIn("BrokenRefs=2", proc.stdout)
            self.assertIn("Spec=spec.html(", proc.stdout)
            self.assertNotIn("reference BR-001", proc.stdout)
            self.assertNotIn("reference BR-011", proc.stdout)

            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Build BR-001 and SEC-003\n", encoding="utf-8")
            (repo / "docs" / "DECISIONS.md").write_text("| ID | Decision |\n|---|---|\n| ADR-001 | Uses UI-002 |\n", encoding="utf-8")
            ok = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("BrokenRefs=0", ok.stdout)

    def test_sec_definitions_require_acceptance_like_br_and_inv(self) -> None:
        verify = _load_script("sp_verify_s3_sec", "sp-verify.py")
        lines = [
            (1, "- **`SEC-001` — No eval on user input.**"),
            (2, "- **`SEC-002` — Escape output.** **Acceptance:** lint rule passes."),
            (3, "- **`UI-001` — Layout.**"),
            (4, "- **`SEC-003` — RETIRED: old rule.**"),
        ]
        _, errors = verify.parse_specs([("docs/SPEC.md", lines)])
        self.assertEqual(errors, ["docs/SPEC.md:1 SEC-001 missing Acceptance check"])

    def test_template_literals_do_not_trigger_comment_todo(self) -> None:
        verify = _load_script("sp_verify_s3_tpl", "sp-verify.py")
        for line in (
            "const s = `// TODO later`;",
            'const s = "// TODO later";',
            "const s = '// FIXME later';",
            "const t = `it's // TODO ${x}`;",
            "const u = `a ${b}` + `// TODO`;",
            "const open = `// TODO inside a multi-line template",
        ):
            self.assertEqual(verify.scan_code_line("src/a.ts", 1, line), [], line)
        for line in ("const t = `it's ok`; // TODO fix", "foo(); // TODO real", "/* FIXME: real */"):
            self.assertEqual(len(verify.scan_code_line("src/a.ts", 1, line)), 1, line)
        self.assertEqual(len(verify.scan_code_line("a.py", 1, "x = 1  # TODO real")), 1)
        self.assertEqual(len(verify.scan_code_line("a.php", 1, "$x = `ls`; // TODO real")), 1)

    def test_git_diff_mode_checks_loc_only_for_changed_and_untracked_files(self) -> None:
        verify = _load_script("sp_verify_s3_loc", "sp-verify.py")
        big = "".join(f"export const v{i} = {i};\n" for i in range(900))
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True)
            _git(repo, "init", "-q", "-b", "main")
            (repo / "src" / "big.ts").write_text(big, encoding="utf-8")
            (repo / "src" / "small.ts").write_text("export const s = 1;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.email=t@e.com", "-c", "user.name=T", "commit", "-q", "-m", "init")

            with mock.patch.object(verify, "list_prod_files", side_effect=AssertionError("full-tree walk in git-diff mode")):
                is_git, mode, issues, warns = verify.check_code_hygiene(repo)
            self.assertEqual((is_git, mode, issues, warns), (True, "git-diff", [], []))

            full_git, full_mode, _, full_warns = verify.check_code_hygiene(repo, full_scan=True)
            self.assertTrue(full_mode.startswith("full-scan"))
            self.assertEqual(len(full_warns), 1)
            self.assertIn("src/big.ts is 900 LOC", full_warns[0])

            (repo / "src" / "big.ts").write_text(big + "export const extra = 1;\n", encoding="utf-8")
            (repo / "src" / "new_big.ts").write_text(big, encoding="utf-8")
            with mock.patch.object(verify, "list_prod_files", side_effect=AssertionError("full-tree walk in git-diff mode")):
                _, mode, _, warns = verify.check_code_hygiene(repo)
            self.assertEqual(mode, "git-diff")
            self.assertEqual(sorted(w.split(" is ")[0] for w in warns), ["src/big.ts", "src/new_big.ts"])


class Stage4WaveRunnerParityTests(unittest.TestCase):
    def test_py_hits_case_insensitive_fallback_without_rg(self) -> None:
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "a.ts").write_text("export function loadWidgetData() {}\n", encoding="utf-8")
            with mock.patch("_sp_context.shutil.which", return_value=None):
                pack = build_context_pack(repo, "Check `LoadWidgetData` and `MissingThing`.")
            self.assertIn("`LoadWidgetData` [src 1, tests 0, docs 0] [case-insensitive match only]", pack)
            self.assertIn("`MissingThing`: 0 hits", pack)

    def test_solution_tsconfig_and_composer_which_in_detect_gate_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "package.json").write_text(json.dumps({"dependencies": {"vue": "3"}, "devDependencies": {"vue-tsc": "2"}}), encoding="utf-8")
            (repo / "tsconfig.json").write_text(
                json.dumps({"files": [], "references": [{"path": "./tsconfig.app.json"}, {"path": "./tsconfig.node.json"}]}),
                encoding="utf-8",
            )
            (repo / "tsconfig.app.json").write_text("{}", encoding="utf-8")
            (repo / "tsconfig.node.json").write_text("{}", encoding="utf-8")
            (repo / "composer.json").write_text(json.dumps({"scripts": {"analyse": "phpstan"}}), encoding="utf-8")
            with mock.patch("shutil.which", return_value=None):
                info = waves.detect_gate_commands(repo)
            self.assertIn("npx --no-install vue-tsc -p tsconfig.app.json --noEmit", info["full"])
            self.assertIn("npx --no-install vue-tsc -p tsconfig.node.json --noEmit", info["full"])
            self.assertNotIn("npx --no-install vue-tsc --noEmit", info["full"])
            self.assertFalse(any(c.startswith("composer run") for c in info["full"]))

    def test_collect_changed_files_filters_deleted_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            (repo / "src").mkdir()
            (repo / "src" / "keep.ts").write_text("export const k = 1;\n", encoding="utf-8")
            (repo / "src" / "gone.ts").write_text("export const g = 1;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "add two")
            start = waves.git_head_sha(repo)
            (repo / "src" / "gone.ts").unlink()
            (repo / "src" / "keep.ts").write_text("export const k = 2;\n", encoding="utf-8")
            changed = waves.collect_changed_files(repo, ["src/nonexistent.ts", "src/keep.ts"], base_sha=start)
            self.assertEqual(changed, ["src/keep.ts"])

    def test_continue_and_retry_prompts_emit_zero_stack_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "App.vue").write_text("<template/>\n", encoding="utf-8")
            stage = {"id": "Stage-1", "rawHeading": "## Stage-1 [ ]", "body": "Edit `src/App.vue`."}
            cont_p = waves.build_continue_prompt(stage, repo, "docs/PLAN.md", "BUDGET: rest", [], plugin_root=PLUGIN_ROOT)
            retry_p = waves.build_retry_prompt(stage, repo, "docs/PLAN.md", "npm test", "err", plugin_root=PLUGIN_ROOT)
            self.assertNotIn("Stack Guardrails", cont_p)
            self.assertNotIn("Stack Guardrails", retry_p)
            self.assertNotIn("vue-vite", cont_p)
            self.assertNotIn("vue-vite", retry_p)

    def test_runner_budget_continuation_and_retry_model_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)
            calls: list[tuple[str, str]] = []
            marker = repo / "gate_once.txt"
            gate_cmd = f"python3 -c \"import pathlib,sys; p=pathlib.Path('{marker}'); p.exists() or (p.write_text('1'), sys.exit(1))\""

            async def agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                calls.append((role, model))
                if role == "Wave Stage-1":
                    return {"status": "needs_user", "summary": "halfway", "blocker": "BUDGET: wire tests", "changed_files": ["src/a.ts"]}
                if role == "Continue Stage-1":
                    (repo / "src").mkdir(exist_ok=True)
                    (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                    return {"status": "done", "summary": "finished", "blocker": "", "changed_files": ["src/a.ts"]}
                if role == "Fix Stage-1":
                    return {"status": "done", "summary": "fixed", "blocker": "", "changed_files": ["src/a.ts"]}
                return "ok"

            report, _ = _run_runner(
                {"repo_root": str(repo), "gate_full": [gate_cmd], "worker_model": "Gemini Helium (High)", "gate_timeout": 45, "run_final_sync": False},
                agent,
            )
            self.assertIsNone(report["haltedReason"], report)
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(
                calls,
                [
                    ("Wave Stage-1", "Gemini Helium (High)"),
                    ("Continue Stage-1", "Gemini Helium (High)"),
                    ("Fix Stage-1", "Gemini Neon (High)"),
                ],
            )
            self.assertEqual(report["continuations"], 1)
            self.assertEqual(report["retries"], 1)
            self.assertGreaterEqual(report["elapsedSec"], 0.0)
            self.assertTrue(any(t["cmd"] == gate_cmd and t["passed"] is False for t in report["gateTimings"]))
            self.assertTrue(any(t["cmd"] == gate_cmd and t["passed"] is True for t in report["gateTimings"]))

    def test_runner_halts_on_stage_too_large_and_runner_locked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big_plan = "# Plan\n\n## Stage-1 [ ] Big\nTarget files:\n" + "".join(f"- src/f{i}.ts\n" for i in range(7))
            repo = _init_feature_repo(td, plan=big_plan)
            report, _ = _run_runner({"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"], "run_final_sync": False}, _make_agent(repo, [], []))
            self.assertEqual(report["haltedReason"], "Stage-1_stage_too_large")

            ok, _ = waves.acquire_run_lock(repo)
            self.assertTrue(ok)
            try:
                locked_report, _ = _run_runner({"repo_root": str(repo)}, _make_agent(repo, [], []))
                self.assertEqual(locked_report["haltedReason"], "runner_locked")
            finally:
                waves.release_run_lock(repo)


    def test_gate_unterminated_quote_and_phpstan_env_retry(self) -> None:
        import _sp_common as common

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            bad = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ['python3 -c "unterminated'])
            self.assertFalse(bad["passed"])
            self.assertEqual(bad["failedCmd"], 'python3 -c "unterminated')
            self.assertEqual(bad["results"][-1]["exitCode"], -2)

            self.assertTrue(common.needs_phpstan_debug_retry(["FOO=1", "vendor/bin/phpstan", "analyse"], "socket error"))
            log = repo / "phpstan.log"
            _logging_exe(
                repo / "vendor" / "bin" / "phpstan",
                log,
                "if '--debug' not in sys.argv:\n"
                "    sys.stderr.write('stream_socket_server(): Operation not permitted\\n')\n"
                "    raise SystemExit(255)\n",
            )
            ok = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["FOO=1 vendor/bin/phpstan analyse --no-progress"])
            self.assertTrue(ok["passed"], ok)
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertNotIn("--debug", lines[0])
            self.assertIn("--debug", lines[1])

    def test_sp_sync_skill_invokes_run_workflow_on_apply_all(self) -> None:
        sync_md = (PLUGIN_ROOT / "skills" / "sp-sync" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("run_workflow", sync_md)
        self.assertIn("sp-wave-runner.py", sync_md)


class ContextSignalsAndReadWarningTests(unittest.TestCase):
    def test_focus_files_and_confidence_levels(self) -> None:
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "Bar.vue").write_text("<template/>\n" * 5, encoding="utf-8")
            (repo / "src" / "other.ts").write_text("export const zzzUnrelated = 1\n", encoding="utf-8")
            focused = build_context_pack(repo, "it jumps", focus_files=["src/Bar.vue", "/outside/x.ts"], report_confidence=True)
            self.assertIn("Files focused by the user", focused)
            self.assertIn("`src/Bar.vue` (5 L)", focused)
            self.assertNotIn("/outside/x.ts", focused)
            self.assertIn("Confidence: CONFIDENT.", focused)
            none = build_context_pack(repo, "qwertyuiop asdfghjkl", report_confidence=True)
            self.assertIn("Confidence: NONE.", none)
            self.assertIn("Ask the user for one hint", none)
            self.assertEqual(build_context_pack(repo, "", report_confidence=True), "")

    def test_plain_word_commonness_is_relative_to_repo_size(self) -> None:
        from _sp_context import _rank_plain_files

        files = [f"src/f{i}.ts" for i in range(100)]
        common = {"widget": [(f, 1, "widget") for f in files[:40]]}  # 40% of files: ignored
        rare = {"widget": [(f, 1, "widget") for f in files[:5]]}  # 5% of files: ranked
        self.assertEqual(_rank_plain_files(["widget"], common, files), [])
        self.assertEqual(len(_rank_plain_files(["widget"], rare, files)), 5)
        tiny = [f"src/f{i}.ts" for i in range(4)]
        self.assertTrue(_rank_plain_files(["widget"], {"widget": [(f, 1, "widget") for f in tiny[:3]]}, tiny))

    def test_context_cli_no_confidence_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.ts").write_text("export const alphaThing = 1\n", encoding="utf-8")
            with_conf = run_script("sp-context.py", [str(repo), "--no-git", "--text", "`alphaThing`"])
            without = run_script("sp-context.py", [str(repo), "--no-git", "--no-confidence", "--text", "`alphaThing`"])
            self.assertIn("Confidence:", with_conf.stdout)
            self.assertNotIn("Confidence:", without.stdout)
            self.assertIn("alphaThing", without.stdout)

    def test_non_latin_keywords_are_skipped(self) -> None:
        from _sp_context import build_context_pack, extract_keywords, extract_plain_words

        self.assertEqual(extract_keywords("Проверь `таблица`, `кнопка` и `FloatingSelectionBar`."), ["FloatingSelectionBar"])
        self.assertEqual(extract_plain_words("таблица прыгает selection"), ["selection"])
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.ts").write_text("// таблица\nexport const selectionBar = 1\n", encoding="utf-8")
            pack = build_context_pack(repo, "таблица прыгает", extra_keywords=["таблица", "selectionBar"])
            self.assertNotIn("таблица", pack)
            self.assertIn("selectionBar", pack)

    def test_word_boundary_match(self) -> None:
        from _sp_context import _match

        self.assertTrue(_match("useUser", "const a = useUser()"))
        self.assertFalse(_match("useUser", "const a = useUserStore()"))
        self.assertTrue(_match("src/a.ts", "import x from 'src/a.ts'"))

    def test_guard_warns_on_unchanged_reread_without_blocking(self) -> None:
        guard = _load_script("sp_guard_reread", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.txt"
            f.write_text("x\n" * 2000, encoding="utf-8")
            ws = [td]
            state: dict = {"consecutiveFailures": 0, "failedTargets": {}, "dirtyWrite": False, "reads": {}}

            def pre(args: dict) -> dict:
                return guard.handle_pre_tool_use({"toolCall": {"name": "read_file", "args": args}, "workspacePaths": ws}, {}, state)

            def post(name: str, args: dict) -> None:
                guard.handle_post_tool_use({"toolCall": {"name": name, "args": args}, "workspacePaths": ws}, state)

            whole = {"Path": str(f)}
            self.assertEqual(pre(whole), {"decision": "allow"})
            post("read_file", whole)
            warned = pre(whole)
            self.assertEqual(warned["decision"], "allow")
            self.assertIn("Already read", warned["reason"])
            self.assertIn("reason", pre({"Path": str(f), "StartLine": 10, "EndLine": 50}))
            self.assertNotIn("reason", pre({"Path": str(f), "StartLine": 900, "EndLine": 950}))
            self.assertNotIn("reason", pre({"Path": str(f), "ByteOffset": 100}))
            post("edit_file", whole)
            self.assertNotIn("reason", pre(whole))

    def test_guard_read_log_survives_new_prompt(self) -> None:
        guard = _load_script("sp_guard_reread_state", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_text(json.dumps({"lastUserInput": "a", "reads": {"file:x.py": [[1, 800, 5]]}}), encoding="utf-8")
            fresh = guard.load_state(path, "another prompt")
            self.assertEqual(fresh["reads"], {"file:x.py": [[1, 800, 5]]})

    def test_guard_blocks_bulk_test_edits_after_limit(self) -> None:
        guard = _load_script("sp_guard_bulk_tests", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            state: dict = {"consecutiveFailures": 0, "failedTargets": {}, "editedTestFiles": [], "reads": {}}
            policy = {"limits": {"maxEditedTestFilesPerTurn": 6}}

            def pre(path: str) -> dict:
                return guard.handle_pre_tool_use(
                    {"toolCall": {"name": "edit_file", "args": {"Path": path}}, "workspacePaths": ws},
                    policy,
                    state,
                )

            def post(path: str) -> None:
                guard.handle_post_tool_use(
                    {"toolCall": {"name": "edit_file", "args": {"Path": path}}, "workspacePaths": ws},
                    state,
                )

            for i in range(6):
                p = str(Path(td) / "tests" / f"t{i}.test.ts")
                self.assertEqual(pre(p)["decision"], "allow")
                post(p)

            # Re-editing an already-edited test file is allowed
            self.assertEqual(pre(str(Path(td) / "tests" / "t0.test.ts"))["decision"], "allow")
            # Editing a non-test file is allowed
            self.assertEqual(pre(str(Path(td) / "src" / "app.ts"))["decision"], "allow")
            # 7th distinct test file is blocked
            blocked = pre(str(Path(td) / "tests" / "t6.test.ts"))
            self.assertEqual(blocked["decision"], "deny")
            self.assertIn("invoke_subagent", blocked["reason"])

    def test_guard_blocks_repeat_full_test_without_targeted_run(self) -> None:
        guard = _load_script("sp_guard_full_test", "sp-guard.py")
        self.assertEqual(guard.detect_test_command_kind("npm run test"), "full")
        self.assertEqual(guard.detect_test_command_kind("npm run test:unit"), "full")
        self.assertEqual(guard.detect_test_command_kind("npx vitest run"), "full")
        self.assertEqual(guard.detect_test_command_kind("npx vitest run tests/a.test.ts"), "targeted")
        self.assertIsNone(guard.detect_test_command_kind("npm run typecheck"))

        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            state: dict = {
                "consecutiveFailures": 0,
                "failedTargets": {},
                "fullTestRuns": 0,
                "dirtySinceTargetedTest": False,
                "reads": {},
            }
            policy = {"limits": {"maxFullTestRunsWithoutTargeted": 1}}

            def pre_cmd(cmd: str) -> dict:
                return guard.handle_pre_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": ws},
                    policy,
                    state,
                )

            def post_cmd(cmd: str, err: str = "") -> None:
                guard.handle_post_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": ws, "error": err},
                    state,
                )

            # First full test run is allowed (even if it fails)
            self.assertEqual(pre_cmd("npm run test")["decision"], "allow")
            post_cmd("npm run test", err="Command exited with code 1")
            # Edit a file
            guard.handle_post_tool_use(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws},
                state,
            )
            # Second full test run without targeted test is blocked
            blocked = pre_cmd("npm run test")
            self.assertEqual(blocked["decision"], "deny")
            self.assertIn("targeted", blocked["reason"].lower())
            self.assertIn("Gate-Fast", blocked["reason"])
            self.assertNotIn("vitest", blocked["reason"])
            self.assertNotIn("npm run", blocked["reason"])
            # Targeted test clears dirtySinceTargetedTest
            self.assertEqual(pre_cmd("npx vitest run tests/a.test.ts")["decision"], "allow")
            post_cmd("npx vitest run tests/a.test.ts")
            # Final full test run is now allowed
            self.assertEqual(pre_cmd("npm run test")["decision"], "allow")

    def test_guard_polyglot_targeted_tests_and_sp_verify_reset(self) -> None:
        guard = _load_script("sp_guard_polyglot_tests", "sp-guard.py")
        for cmd in (
            "pnpm vitest run tests/a.test.ts",
            "pnpm exec vitest run tests/a.test.ts",
            "yarn vitest run tests/a.spec.ts",
            "bun test tests/a.test.ts",
            "pytest tests/test_a.py",
            "vendor/bin/phpunit tests/FooTest.php",
            "go test ./pkg/foo",
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), "targeted", cmd)
        for cmd in ("pnpm vitest run", "pytest", "phpunit", "go test ./...", 'python3 -B -m unittest discover -s tests -p "test_*.py"'):
            self.assertEqual(guard.detect_test_command_kind(cmd), "full", cmd)

        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            state: dict = {
                "consecutiveFailures": 0,
                "failedTargets": {},
                "fullTestRuns": 0,
                "dirtySinceTargetedTest": False,
                "dirtyWrite": False,
                "reads": {},
            }
            policy = {"limits": {"maxFullTestRunsWithoutTargeted": 1}}
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws, "error": "exit 1"}, state)
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws}, state)
            self.assertTrue(state["dirtyWrite"])
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "deny")
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm vitest run tests/a.test.ts"}}, "workspacePaths": ws}, state)
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "allow")
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -B scripts/sp-verify.py ."}}, "workspacePaths": ws}, state)
            self.assertFalse(state["dirtyWrite"])

            # Doc-only edits keep dirtyWrite=True for Stop verify, but do NOT trigger dirtySinceTargetedTest
            state["dirtySinceTargetedTest"] = False
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "AGENTS.md")}}, "workspacePaths": ws}, state)
            guard.handle_post_tool_use({"toolCall": {"name": "write_file", "args": {"Path": str(Path(td) / "docs" / "PLAN.md")}}, "workspacePaths": ws}, state)
            self.assertTrue(state["dirtyWrite"])
            self.assertFalse(state["dirtySinceTargetedTest"])
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "allow")
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws}, state)
            self.assertTrue(state["dirtySinceTargetedTest"])
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "deny")

    def test_context_v43_identifiers_focus_spec_ranking_repomap_and_ctags_cache(self) -> None:
        import hashlib
        from _sp_context import _git_changed, build_context_pack, extract_keywords, extract_plain_words
        import _sp_symbols as syms

        kws = extract_keywords("Stage-1 OPFS_LIMITS BACKUP_TOO_LARGE backup-dag-validator projects-catalog SEC-001")
        for tok in ("OPFS_LIMITS", "BACKUP_TOO_LARGE", "backup-dag-validator", "projects-catalog", "SEC-001"):
            self.assertIn(tok, kws)
        self.assertNotIn("Stage-1", kws)

        plain = extract_plain_words("move this with check opfs wasm modal phase")
        self.assertEqual(plain, ["opfs", "wasm", "modal", "phase"])

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "docs" / "specs").mkdir(parents=True)
            (repo / "tests").mkdir()
            (repo / "src" / "a.ts").write_text("export function alphaAlpha() { return 1 }\n", encoding="utf-8")
            (repo / "src" / "b.ts").write_text("import { alphaAlpha } from './a'\nexport const betaBeta = alphaAlpha()\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] DB-001\n", encoding="utf-8")
            (repo / "docs" / "specs" / "06-storage.md").write_text("- **DB-001** — Primary storage contract.\n", encoding="utf-8")
            (repo / "tests" / "db.test.ts").write_text("// DB-001\n", encoding="utf-8")
            (repo / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            (repo / "package-lock.json").write_text("{}\n", encoding="utf-8")

            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            changed = _git_changed(repo)
            self.assertNotIn("pnpm-lock.yaml", changed)
            self.assertNotIn("package-lock.json", changed)
            self.assertNotIn("docs/PLAN.md", changed)
            self.assertIn("src/a.ts", changed)

            spec_pack = build_context_pack(repo, "DB-001", git_signals=False)
            self.assertIn("SPEC-DEF docs/specs/06-storage.md:", spec_pack)

            space_focus = run_script("sp-context.py", [str(repo), "--no-git", "--focus", "src/a.ts src/b.ts", "--text", "alphaAlpha"])
            comma_focus = run_script("sp-context.py", [str(repo), "--no-git", "--focus", "src/a.ts,src/b.ts", "--text", "alphaAlpha"])
            self.assertEqual(space_focus.returncode, 0)
            self.assertIn("`src/a.ts`", space_focus.stdout)
            self.assertIn("`src/b.ts`", space_focus.stdout)
            self.assertEqual(space_focus.stdout, comma_focus.stdout)

            prose_fallback = run_script("sp-context.py", [str(repo), "--no-git", "--no-confidence", "--text", "Phase 2A"])
            self.assertEqual(prose_fallback.returncode, 0)
            self.assertIn("## Repo Map", prose_fallback.stdout)
            self.assertIn("src/a.ts", prose_fallback.stdout)

            if syms.ctags_bin():
                cache_file = Path(tempfile.gettempdir()) / f"sp-ctags-{hashlib.sha1(str(repo.resolve()).encode('utf-8')).hexdigest()[:12]}.json"
                cache_file.unlink(missing_ok=True)
                try:
                    t1 = syms.load_tags(repo, files=["src/a.ts", "src/b.ts"])
                    self.assertTrue(any(t["name"] == "alphaAlpha" for t in t1))
                    with mock.patch.object(syms.subprocess, "run", side_effect=AssertionError("ctags should hit cache")) as _:
                        t2 = syms.load_tags(repo, files=["src/a.ts", "src/b.ts"])
                    self.assertEqual(t1, t2)
                    (repo / "src" / "a.ts").write_text("export function alphaAlpha() { return 1 }\nexport function gammaGamma() { return 2 }\n", encoding="utf-8")
                    t3 = syms.load_tags(repo, files=["src/a.ts", "src/b.ts"])
                    self.assertTrue(any(t["name"] == "gammaGamma" for t in t3))
                finally:
                    cache_file.unlink(missing_ok=True)

    def test_v43_soft_budgets_digest_monoliths_cards_and_chained_phpstan(self) -> None:
        import _sp_common as common
        import _sp_waves as waves

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            (repo / "src").mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: `echo ok`\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Do\n" + ("x" * 17500) + "\n", encoding="utf-8")
            soft = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(soft.returncode, 0, soft.stdout)
            self.assertIn("SOFT-OVER", soft.stdout)
            self.assertIn("WARN:", soft.stdout)
            strict = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("ERR:", strict.stdout)
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Do\n" + ("x" * 21500) + "\n", encoding="utf-8")
            hard = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(hard.returncode, 0)

            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Do\n", encoding="utf-8")
            inv_lines = [f"- **`BR-{i:03d}`**: Rule {i} must hold. **Acceptance:** `[UNIT]` check {i}." for i in range(1, 61)]
            (repo / "docs" / "SPEC.md").write_text("# Spec\n" + "\n".join(inv_lines) + "\n", encoding="utf-8")
            (repo / "src" / "giantEngine.ts").write_text(
                "export function bigStart() {}\n" + "\n".join(f"const line{i} = {i};" for i in range(600)) + "\n",
                encoding="utf-8",
            )
            dg = run_script("sp-audit-prep.py", ["digest", str(repo), "--lens", "arch"])
            self.assertEqual(dg.returncode, 0, dg.stdout + dg.stderr)
            self.assertIn("Monolith Symbol Index", dg.stdout)
            self.assertIn("src/giantEngine.ts", dg.stdout)

            log = repo / "phpstan.log"
            _logging_exe(
                repo / "vendor" / "bin" / "phpstan",
                log,
                "if '--debug' not in sys.argv:\n"
                "    sys.stderr.write('stream_socket_server(): Operation not permitted\\n')\n"
                "    raise SystemExit(255)\n",
            )
            ok = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["echo ok && vendor/bin/phpstan analyse --no-progress"])
            self.assertTrue(ok["passed"], ok)
            self.assertIn("--debug", log.read_text(encoding="utf-8").splitlines()[-1])

    def test_v44_e2e_deferral_read_discipline_and_compare_sessions(self) -> None:
        import importlib.util

        self.assertTrue(waves.is_e2e_stage({"rawHeading": "## Stage-7 [ ] `@real-opfs` E2E", "body": "- `tests/e2e/app.spec.ts` (`[E2E]`)"}))
        self.assertTrue(waves.is_e2e_stage({"rawHeading": "## Stage-2 [ ] Verify", "body": "Gate-Fast: `npm run test:e2e`"}))
        self.assertFalse(waves.is_e2e_stage({"rawHeading": "## Stage-1 [ ] Core SQL", "body": "- `tests/integration/core.test.ts` (`[INT]`)"}))

        plan_e2e = (
            "# Plan\n\n"
            "## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n\n"
            "## Stage-2 [ ] Browser `[E2E]`\nTarget files:\n- tests/e2e/a.spec.ts\nGate-Fast: `npm run test:e2e`\n"
        )
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan=plan_e2e)
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "package.json").write_text(
                json.dumps({"scripts": {"typecheck": "echo ok", "test": "echo ok", "test:e2e": "playwright test"}}),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "pkg")

            async def fake_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role.startswith("Wave Stage-1"):
                    (repo / "src").mkdir(exist_ok=True)
                    (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                    return {"status": "done", "summary": "core", "blocker": "", "changed_files": ["src/a.ts"]}
                if role.startswith("Wave Stage-2"):
                    (repo / "tests" / "e2e").mkdir(parents=True, exist_ok=True)
                    (repo / "tests" / "e2e" / "a.spec.ts").write_text("export const e2e = 1;\n", encoding="utf-8")
                    return {"status": "done", "summary": "e2e", "blocker": "", "changed_files": ["tests/e2e/a.spec.ts"]}
                return "Checked: 2 files, 0 drifts"

            report, logs = _run_runner({"repo_root": str(repo), "auto_commit": "off"}, fake_agent)
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(report["unverifiedE2eStages"], ["Stage-2"])
            self.assertTrue(any("DEFERRED-E2E Stage-2" in ln for ln in logs))
            self.assertTrue(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-2"))

            sync_prompt = waves.build_final_sync_prompt(repo, PLUGIN_ROOT, "ok", ["src/a.ts"])
            self.assertIn("<=20", sync_prompt)

        build_md = (PLUGIN_ROOT / "skills" / "sp-build" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Post-Runner Handoff", build_md)
        self.assertIn("unverifiedE2eStages", build_md)
        worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("<= 30 read_file calls", worker_md)
        self.assertIn("Never re-read", worker_md)

        cs_path = PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"
        spec = importlib.util.spec_from_file_location("compare_sessions", cs_path)
        cs = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(cs)

        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Execute ONLY `Stage-3` in `/repo`. Do not run /sp-ship or /sp-verify. </USER_REQUEST>"),
            "wave:Stage-3",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Fix deterministic verification failure after `Stage-5` in `/repo`. </USER_REQUEST>"),
            "fix:Stage-5",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Continue `Stage-2` in `/repo`. </USER_REQUEST>"),
            "cont:Stage-2",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Run a strict read-only scoped `/sp-sync all` audit in `/repo`. Ready for /sp-ship. </USER_REQUEST>"),
            "wave:sync",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> /sp-build Stage-4 </USER_REQUEST>"),
            "/sp-build Stage-4",
        )

    def test_v45_chained_e2e_filter_halted_tail_and_repo_compare(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan="# Plan\n\n## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n")
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "Gate-Full: `pnpm run typecheck && pnpm run test && pnpm run test:e2e:opfs && "
                "python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py . --strict-budgets --full-scan`\n",
                encoding="utf-8",
            )
            gate = waves.detect_gate_commands(repo)
            self.assertEqual(gate["full"], ["pnpm run typecheck && pnpm run test"])
            self.assertEqual(gate["skippedE2e"], ["pnpm run test:e2e:opfs"])

            (repo / "fail.py").write_text(
                "import sys\nprint('OK_LINE ' * 450)\nprint('FINAL_ROOT_CAUSE_BOOM')\nsys.exit(1)\n",
                encoding="utf-8",
            )
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: `python3 fail.py`\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "gate")

            async def ok_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                (repo / "src").mkdir(exist_ok=True)
                (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.ts"]}

            report, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "max_retries": 0}, ok_agent)
            self.assertEqual(report["haltedReason"], "Stage-1_gate_failed")
            self.assertIn("FINAL_ROOT_CAUSE_BOOM", report["haltedDetail"])

            brain = Path(td) / "brain"
            for cid, ws_path in (("aaaa1111", "/work/alpha/src/a.ts"), ("bbbb2222", "/work/beta/src/b.ts")):
                log_dir = brain / cid / ".system_generated" / "logs"
                log_dir.mkdir(parents=True)
                events = [
                    {"type": "USER_INPUT", "content": "<USER_REQUEST> /sp-build Stage-1 </USER_REQUEST>"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "input_tokens": 12000,
                        "cache_read_tokens": 0,
                        "output_tokens": 200,
                        "model": "gemini-test",
                        "tool_calls": [{"name": "read_file", "args": {"Path": ws_path}}],
                    },
                ]
                (log_dir / "transcript.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"),
                    "--brain-dir",
                    str(brain),
                    "--latest",
                    "5",
                    "--only-builds",
                    "--repo",
                    "alpha",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("aaaa1111", proc.stdout)
            self.assertNotIn("bbbb2222", proc.stdout)

    def test_v46_worker_bulk_test_exempt_and_cold_metric(self) -> None:
        import importlib.util

        guard = _load_script("sp_guard_worker_exempt", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            policy = {"limits": {"maxEditedTestFilesPerTurn": 6}}
            edited = [f"file:tests/t{i}.test.ts" for i in range(6)]
            target = str(Path(td) / "tests" / "t6.test.ts")

            def check(extra_payload: dict) -> dict:
                state = {"consecutiveFailures": 0, "failedTargets": {}, "editedTestFiles": list(edited), "reads": {}}
                payload = {
                    "toolCall": {"name": "edit_file", "args": {"Path": target}},
                    "workspacePaths": ws,
                    **extra_payload,
                }
                return guard.handle_pre_tool_use(payload, policy, state)

            self.assertEqual(check({"lastUserInput": "/sp-build Stage-7"})["decision"], "deny")
            for prompt in (
                "<USER_REQUEST> Execute ONLY `Stage-7` in `/repo`. </USER_REQUEST>",
                "Continue `Stage-7` in `/repo`.",
                "Fix deterministic verification failure after `Stage-7` in `/repo`.",
            ):
                self.assertEqual(check({"lastUserInput": prompt})["decision"], "allow", prompt)
            self.assertEqual(check({"lastUserInput": "/sp-build Stage-7", "isSubagent": True})["decision"], "allow")
            self.assertEqual(check({"lastUserInput": "/sp-build Stage-7", "agentName": "sp-wave-worker"})["decision"], "allow")

            worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
            self.assertIn("absolute paths", worker_md)
            plan_md = (PLUGIN_ROOT / "skills" / "sp-plan" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("<= 8` affected test files", plan_md)

            cs_path = PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"
            spec = importlib.util.spec_from_file_location("compare_sessions_v46", cs_path)
            cs = importlib.util.module_from_spec(spec)
            assert spec and spec.loader
            spec.loader.exec_module(cs)

            tp = Path(td) / "transcript.jsonl"
            events = [
                {"type": "USER_INPUT", "content": "<USER_REQUEST> Execute ONLY `Stage-1` in `/repo`. </USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 12000, "cache_read_tokens": 0, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 48000, "cache_read_tokens": 12000, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 20000, "cache_read_tokens": 60000, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 90000, "cache_read_tokens": 10000, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 105000, "cache_read_tokens": 0, "output_tokens": 100, "model": "m2"},
            ]
            tp.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
            parsed = cs.parse_transcript(tp)
            self.assertEqual(parsed["cold_in"], 195000)
            self.assertEqual(parsed["model_switches"], 1)

    def test_v47_batch6_targeted_vitest_progress_retry_and_prompts(self) -> None:
        from _sp_common import run_safe_command_detailed

        guard = _load_script("sp_guard_v47", "sp-guard.py")
        for cmd in (
            "pnpm vitest run schema-triggers backup-security",
            "pnpm exec vitest run i18n-core",
            "pnpm run test -- schema-triggers",
            'npx vitest run -t "handles edge"',
            "npx jest --testNamePattern=foo",
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), "targeted", cmd)
        for cmd in (
            "pnpm vitest run",
            "pnpm vitest run --reporter verbose",
            "pnpm vitest run --config vitest.config.ts",
            "pnpm vitest run -c vitest.config.ts",
            "pnpm vitest run .",
            "pnpm run test",
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), "full", cmd)

        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            policy = {"limits": {"maxFullTestRunsWithoutTargeted": 1}}
            state: dict = {
                "consecutiveFailures": 0,
                "failedTargets": {},
                "fullTestRuns": 0,
                "dirtySinceTargetedTest": False,
                "reads": {},
            }
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws, "error": "exit 1"}, state)
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws}, state)
            self.assertEqual(
                guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm vitest run schema-triggers"}}, "workspacePaths": ws}, policy, state)["decision"],
                "allow",
            )
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm vitest run schema-triggers"}}, "workspacePaths": ws}, state)
            self.assertFalse(state["dirtySinceTargetedTest"])
            self.assertEqual(
                guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"],
                "allow",
            )

            repo = _init_feature_repo(td, plan="# Plan\n\n## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n")
            (repo / "step1.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            (repo / "step2.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: `python3 step1.py && python3 step2.py`\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "init-gates")

            rc, _, seg = run_safe_command_detailed("python3 step1.py && python3 step2.py", repo, 30)
            self.assertEqual(rc, 1)
            self.assertEqual(seg, "python3 step1.py")
            g0 = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["python3 step1.py && python3 step2.py"])
            self.assertFalse(g0["passed"])
            self.assertEqual(g0["failedSegment"], "python3 step1.py")

            fix_prompts: list[str] = []

            async def advancing_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role.startswith("Wave "):
                    (repo / "src").mkdir(exist_ok=True)
                    (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                elif role.startswith("Fix "):
                    fix_prompts.append(prompt)
                    if len(fix_prompts) == 1:
                        (repo / "step1.py").write_text("print('ok1')\n", encoding="utf-8")
                    else:
                        (repo / "step2.py").write_text("print('ok2')\n", encoding="utf-8")
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.ts"]}

            report, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "max_retries": 1, "run_final_sync": False}, advancing_agent)
            self.assertIsNone(report["haltedReason"])
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(report["retries"], 2)
            self.assertIn("python3 step1.py", fix_prompts[0])
            self.assertIn("python3 step2.py", fix_prompts[1])

            # Stalled gate (same failing segment after retry #1) does NOT get a bonus retry
            stall_dir = Path(td) / "stall"
            stall_dir.mkdir()
            repo_stall = _init_feature_repo(str(stall_dir), plan="# Plan\n\n## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n")
            (repo_stall / "step1.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            (repo_stall / "AGENTS.md").write_text("# Agents\nGate-Full: `python3 step1.py`\n", encoding="utf-8")
            _git(repo_stall, "add", ".")
            _git(repo_stall, "commit", "-q", "-m", "stall-init")

            async def noop_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": []}

            report_stall, _ = _run_runner({"repo_root": str(repo_stall), "auto_commit": "off", "max_retries": 1, "run_final_sync": False}, noop_agent)
            self.assertEqual(report_stall["haltedReason"], "Stage-1_gate_failed")
            self.assertEqual(report_stall["retries"], 1)

        worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("static/type/lint/dead-code check once before `finish`", worker_md)
        ship_md = (PLUGIN_ROOT / "skills" / "sp-ship" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("never mix implementation fixes into the `/sp-ship` chat", ship_md)
        plan_md = (PLUGIN_ROOT / "skills" / "sp-plan" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Exact target prod + test file paths", plan_md)

    def test_v48_batch7_per_segment_timeout_stoploss_unlock_and_research_caps(self) -> None:
        from _sp_common import run_safe_command_detailed

        guard = _load_script("sp_guard_v48", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # 1) Per-segment timeout: two 0.6s segments succeed with timeout=1
            chain_ok = "python3 -c \"import time; time.sleep(0.6)\" && python3 -c \"import time; time.sleep(0.6)\""
            rc_ok, _, seg_ok = run_safe_command_detailed(chain_ok, repo, 1)
            self.assertEqual(rc_ok, 0)
            self.assertEqual(seg_ok, "")

            # 2) Hanging segment 2 reports rc=-1, exact failedSegment, flushed partial output, and timed out
            seg1 = "python3 -c \"print('seg1-ok')\""
            seg2 = "python3 -c \"import sys, time; print('hung-here'); sys.stdout.flush(); time.sleep(3)\""
            chain_hang = f"{seg1} && {seg2}"
            rc_to, out_to, seg_to = run_safe_command_detailed(chain_hang, repo, 1)
            self.assertEqual(rc_to, -1)
            self.assertEqual(seg_to, seg2)
            self.assertIn("timed out", out_to)
            self.assertIn("hung-here", out_to)

            g_to = waves.run_deterministic_gate(repo, PLUGIN_ROOT, [chain_hang], timeout_sec=1)
            self.assertFalse(g_to["passed"])
            self.assertEqual(g_to["failedSegment"], seg2)
            self.assertEqual(g_to["results"][-1]["exitCode"], -1)

            # 3) Stop-loss unlock: explicit read_file hint + suppressed "Already read" warning + clear on read
            f = repo / "a.py"
            f.write_text("x = 1\n", encoding="utf-8")
            ws = [str(repo)]
            state: dict = {"consecutiveFailures": 0, "failedTargets": {}, "dirtyWrite": False, "reads": {}}
            policy = {"limits": {"maxConsecutiveToolFailures": 2}}

            guard.handle_post_tool_use({"toolCall": {"name": "read_file", "args": {"Path": str(f)}}, "workspacePaths": ws}, state)
            for _ in range(2):
                guard.handle_post_tool_use(
                    {"toolCall": {"name": "edit_file", "args": {"Path": str(f)}}, "workspacePaths": ws, "error": "target not found"},
                    state,
                )

            denied = guard.handle_pre_tool_use(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                policy,
                state,
            )
            self.assertEqual(denied["decision"], "deny")
            self.assertIn("read_file", denied["reason"])
            self.assertIn("a.py", denied["reason"])

            unlock_pre = guard.handle_pre_tool_use(
                {"toolCall": {"name": "read_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                policy,
                state,
            )
            self.assertEqual(unlock_pre, {"decision": "allow"})

            guard.handle_post_tool_use(
                {"toolCall": {"name": "read_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                state,
            )
            unblocked = guard.handle_pre_tool_use(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                policy,
                state,
            )
            self.assertEqual(unblocked["decision"], "allow")

        for rel_skill in ("skills/sp-discover/SKILL.md",):
            content = (PLUGIN_ROOT / rel_skill).read_text(encoding="utf-8")
            self.assertIn('Model="flash"', content, rel_skill)
            self.assertIn("<= 25 read_file", content, rel_skill)

    def test_v49_stop_hook_scoped_files_timeout_fail_open_and_loop_cap(self) -> None:
        from unittest import mock

        guard = _load_script("sp_guard_v49", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "nongit_wp"
            (repo / "scripts").mkdir(parents=True)
            (repo / "legacy").mkdir(parents=True)
            (repo / "src").mkdir(parents=True)
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "scripts" / "pull.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            (repo / "legacy" / "bad.php").write_text("<?php var_dump($x);\n", encoding="utf-8")
            (repo / "src" / "dirty.js").write_text("debugger;\n", encoding="utf-8")

            # 1) sp-verify --files scopes hygiene without full-scan; omitting --files still catches untouched bad.php
            scoped_sh = run_script("sp-verify.py", [str(repo), "--files", "scripts/pull.sh"])
            self.assertEqual(scoped_sh.returncode, 0, scoped_sh.stdout + scoped_sh.stderr)
            self.assertIn("scoped-files (0 prod files)", scoped_sh.stdout)

            for arg in ("src/dirty.js", str(repo / "src" / "dirty.js")):
                scoped_js = run_script("sp-verify.py", [str(repo), "--files", arg])
                self.assertNotEqual(scoped_js.returncode, 0, arg)
                self.assertIn("scoped-files (1 prod files)", scoped_js.stdout)
                self.assertIn("src/dirty.js:1", scoped_js.stdout)

            full_nongit = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(full_nongit.returncode, 0)
            self.assertIn("full-scan", full_nongit.stdout)
            self.assertIn("legacy/bad.php:1", full_nongit.stdout)

            # 2) sp-guard PostToolUse + Stop on non-git repo skips untouched legacy/bad.php, catches edited dirty.js
            dd = root / "data"
            env = {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}

            def run_g(payload: dict) -> dict:
                proc = run_script("sp-guard.py", [], stdin_data=json.dumps(payload), env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49a", "lastUserInput": "fix pull.sh",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "scripts/pull.sh"}},
            })
            stop_sh = run_g({
                "hookEventName": "Stop", "conversationId": "v49a", "lastUserInput": "fix pull.sh",
                "terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)],
            })
            self.assertEqual(stop_sh.get("decision"), "allow")

            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49b", "lastUserInput": "fix dirty.js",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "src/dirty.js"}},
            })
            stop_js = run_g({
                "hookEventName": "Stop", "conversationId": "v49b", "lastUserInput": "fix dirty.js",
                "terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)],
            })
            self.assertEqual(stop_js.get("decision"), "continue")
            self.assertIn("src/dirty.js", stop_js.get("reason", ""))

            # 3) TimeoutExpired in handle_stop fails open and clears dirtyWrite
            t_state = {"dirtyWrite": True, "editedFiles": [str(repo / "scripts" / "pull.sh")], "stopContinues": 0}
            with mock.patch.object(guard.subprocess, "run", side_effect=subprocess.TimeoutExpired(["sp-verify"], 6.0)):
                t_out = guard.handle_stop(
                    {"terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)]},
                    {"limits": {"requireStopVerifyOnWrite": True, "maxStopVerifyContinues": 2}},
                    t_state,
                )
            self.assertEqual(t_out.get("decision"), "allow")
            self.assertFalse(t_state["dirtyWrite"])

            # 4) 3 consecutive Stop calls on unfixed AGENTS.md (TBD) -> continue, continue, allow; new edit resets stopContinues
            (repo / "AGENTS.md").write_text("# Agents\nTBD\n", encoding="utf-8")
            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49c", "lastUserInput": "edit doc",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "AGENTS.md"}},
            })
            stop_payload = {
                "hookEventName": "Stop", "conversationId": "v49c", "lastUserInput": "edit doc",
                "terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)],
            }
            self.assertEqual(run_g(stop_payload).get("decision"), "continue")
            self.assertEqual(run_g(stop_payload).get("decision"), "continue")
            self.assertEqual(run_g(stop_payload).get("decision"), "allow")
            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49c", "lastUserInput": "edit doc",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "AGENTS.md"}},
            })
            self.assertEqual(run_g(stop_payload).get("decision"), "continue")

    def test_v50_stack_agnostic_cold_eyes_cap_and_runner_noread(self) -> None:
        cold_eyes = (PLUGIN_ROOT / "agents" / "sp-cold-eyes.md").read_text(encoding="utf-8")
        self.assertIn("<= 25 read_file", cold_eyes)

        sync_skill = (PLUGIN_ROOT / "skills" / "sp-sync" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("<= 25 read_file", sync_skill)

        for rel_skill in ("skills/sp-build/SKILL.md", "skills/sp-sync/SKILL.md"):
            content = (PLUGIN_ROOT / rel_skill).read_text(encoding="utf-8")
            self.assertIn("NEVER `read_file` `sp-wave-runner.py`", content, rel_skill)

        rules_bytes = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_bytes()
        self.assertLessEqual(len(rules_bytes), 1800)
        rules_txt = rules_bytes.decode("utf-8")
        self.assertIn("Gate-Fast", rules_txt)
        self.assertNotIn("vitest", rules_txt)

        guard_txt = (PLUGIN_ROOT / "scripts" / "sp-guard.py").read_text(encoding="utf-8")
        self.assertNotIn("npx vitest run", guard_txt)

    def test_optional_ast_grep_stubbed_and_absent(self) -> None:
        from _sp_audit_tools import run_ast_grep, run_external_scanners
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def targetWidget():\n    return eval('1')\n", encoding="utf-8")
            empty_bin = root / "empty_bin"
            empty_bin.mkdir()
            stub_bin = root / "stub_bin"
            stub_bin.mkdir()
            sg_stub = stub_bin / "sg"
            sg_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "if '--version' in sys.argv:\n"
                "    print('ast-grep 0.30.0')\n"
                "else:\n"
                "    print(json.dumps([\n"
                "        {'file': 'b.py', 'range': {'start': {'line': 5}}, 'text': 'b'},\n"
                "        {'file': 'app.py', 'range': {'start': {'line': 1}}, 'text': 'eval(1)'},\n"
                "    ]))\n",
                encoding="utf-8",
            )
            sg_stub.chmod(0o755)
            shadow_bin = root / "shadow_bin"
            shadow_bin.mkdir()
            shadow_sg = shadow_bin / "sg"
            shadow_sg.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "print('Usage: sg group [[-c] command]', file=sys.stderr)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            shadow_sg.chmod(0o755)

            # Absent sg: skipped cleanly across audit tools, sp-audit-prep, and _sp_context
            with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}, clear=False):
                absent_res = run_ast_grep(repo)
                self.assertEqual(absent_res["tool"], "sg")
                self.assertEqual(absent_res["status"], "SKIPPED")
                scanners_absent = run_external_scanners(repo, "sec", "", PLUGIN_ROOT)
                self.assertTrue(any(s["tool"] == "sg" and s["status"] == "SKIPPED" for s in scanners_absent))
                pack_absent = build_context_pack(repo, "`targetWidget`")
                self.assertIn("targetWidget", pack_absent)
                self.assertNotIn("AST hints (sg):", pack_absent)

            proc_out_absent = run_script("sp-audit-prep.py", ["outline", str(repo), "--json"], env={"PATH": str(empty_bin)})
            self.assertEqual(proc_out_absent.returncode, 0, proc_out_absent.stderr)
            self.assertFalse(json.loads(proc_out_absent.stdout)["optionalTools"]["sg"])

            # Stubbed sg on PATH (isolated from host ast-grep): detected, sorted deterministically, scoped findings emitted
            with mock.patch.dict(os.environ, {"PATH": str(stub_bin) + os.pathsep + str(empty_bin)}, clear=False):
                present_res = run_ast_grep(repo, only_files={"app.py"})
                self.assertEqual(present_res["tool"], "sg")
                self.assertEqual(present_res["status"], "VERIFIED")
                self.assertEqual(present_res["count"], 1)
                self.assertEqual(present_res["findings"][0]["file"], "app.py")
                self.assertEqual(present_res["findings"][0]["line"], 2)
                pack_present = build_context_pack(repo, "`targetWidget`")
                self.assertIn("AST hints (sg): app.py:2, b.py:6", pack_present)

            # Shadow-utils /usr/bin/sg (non ast-grep --version) must be skipped cleanly (F-04)
            with mock.patch.dict(os.environ, {"PATH": str(shadow_bin) + os.pathsep + str(empty_bin)}, clear=False):
                self.assertEqual(run_ast_grep(repo)["status"], "SKIPPED")
                self.assertNotIn("AST hints (sg):", build_context_pack(repo, "`targetWidget`"))
            proc_shadow = run_script("sp-audit-prep.py", ["outline", str(repo), "--json"], env={"PATH": str(shadow_bin) + os.pathsep + str(empty_bin)})
            self.assertEqual(proc_shadow.returncode, 0, proc_shadow.stderr)
            self.assertFalse(json.loads(proc_shadow.stdout)["optionalTools"]["sg"])

            proc_out_present = run_script(
                "sp-audit-prep.py",
                ["outline", str(repo), "--json"],
                env={"PATH": str(stub_bin) + os.pathsep + os.environ.get("PATH", "")},
            )
            self.assertEqual(proc_out_present.returncode, 0, proc_out_present.stderr)
            self.assertTrue(json.loads(proc_out_present.stdout)["optionalTools"]["sg"])

            proc_cc = run_script(
                "sp-audit-prep.py",
                ["crosscut", str(repo), "--lens", "sec"],
                env={"PATH": str(stub_bin) + os.pathsep + os.environ.get("PATH", "")},
            )
            self.assertEqual(proc_cc.returncode, 0, proc_cc.stderr)
            self.assertIn("sg: VERIFIED (matches=1)", proc_cc.stdout)


class TestV5SessionHooksAndUpdate(unittest.TestCase):
    def _write_transcript(self, path: Path, events: list[dict]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    def test_pre_invocation_thresholds_debounce_and_subagent_skip(self) -> None:
        hooks = _load_script("sp_session_hooks_t1", "_sp_session_hooks.py")
        policy = {"limits": {
            "contextWindowTokens": 500_000,
            "contextWarnTokens": 120_000,
            "contextHighTokens": 200_000,
            "contextCriticalTokens": 400_000,
            "enableContextNotice": True,
            "enableAutoHandoff": True,
            "models": {"handoff": "Orchestrator (Neon)"},
        }}
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            state: dict = {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}

            # Under 120K: silent (first scan caches txSize; repeated call does not mutate state)
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "hi"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 50_000, "cache_read_tokens": 40_000},
            ])
            out, changed_first = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertEqual(out, {})
            self.assertTrue(changed_first)
            out_cached, changed_cached = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertEqual(out_cached, {})
            self.assertFalse(changed_cached)
            self.assertEqual(state["ctxNotifiedBucket"], "")

            # 195K (39%): soft warn user_markdown only (below 200K HIGH threshold)
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 95_000, "cache_read_tokens": 100_000},
            ])
            out_w195, changed_w1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm = out_w195["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed_w1)
            self.assertEqual(state["ctxNotifiedBucket"], "warn")
            self.assertIn("references/handoff.md", sm["systemMessage"])
            self.assertIn("scripts/sp-handoff.py", sm["systemMessage"])
            self.assertIn("Orchestrator (Neon)", sm["systemMessage"])
            self.assertNotIn("--model pro", sm["systemMessage"])
            self.assertIn("195K / 500K (39%", sm["metadata"]["user_markdown"])
            self.assertNotIn("HIGH", sm["metadata"]["user_markdown"])
            self.assertNotIn("CRITICAL", sm["metadata"]["user_markdown"])
            self.assertNotIn("Fork", sm["metadata"]["user_markdown"])

            # Repeated call in warn bucket: systemMessage debounces to ""
            out_w2, changed_w2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed_w2)
            self.assertEqual(out_w2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 205K (41%): high escalation from warn at 200K threshold -> 1-time debounced immediate handoff systemMessage
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 105_000, "cache_read_tokens": 100_000},
            ])
            out1, changed1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm1 = out1["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed1)
            self.assertEqual(state["ctxNotifiedBucket"], "high")
            self.assertIn("HIGH: 205K / 500K (41%", sm1["metadata"]["user_markdown"])
            self.assertIn("scripts/sp-handoff.py", sm1["systemMessage"])
            self.assertIn("references/handoff.md", sm1["systemMessage"])

            out2, changed2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed2)
            self.assertEqual(out2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 400K (80%): critical escalation from high
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 100_000, "cache_read_tokens": 300_000},
            ])
            out3, changed3 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm3 = out3["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed3)
            self.assertEqual(state["ctxNotifiedBucket"], "critical")
            self.assertIn("CRITICAL: 400K / 500K (80%", sm3["metadata"]["user_markdown"])
            self.assertIn("scripts/sp-handoff.py", sm3["systemMessage"])
            self.assertIn("references/handoff.md", sm3["systemMessage"])

            out4, changed4 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed4)
            self.assertEqual(out4["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # F3: >256KB trailing GENERIC output still resolves latest PLANNER_RESPONSE
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 90_000, "cache_read_tokens": 60_000},
                {"type": "GENERIC", "content": "x" * 300_000},
            ])
            stats_big = hooks.read_transcript_context(tp)
            self.assertEqual(stats_big["ctxTokens"], 150_000)

            # Skipped on invocationNum > 0 and subagents
            self.assertEqual(hooks.handle_pre_invocation({"invocationNum": 1, "transcriptPath": str(tp)}, policy, state, False), ({}, False))
            self.assertEqual(hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, True), ({}, False))

    def test_pre_invocation_auto_handoff_disabled_fallback_and_policy_merge(self) -> None:
        hooks = _load_script("sp_session_hooks_off", "_sp_session_hooks.py")
        guard = _load_script("sp_guard_policy_merge", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dd = root / "sp-data"
            dd.mkdir(parents=True)

            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                default_pol = guard.load_policy()
                self.assertIs(default_pol["limits"]["enableAutoHandoff"], True)
                self.assertEqual(default_pol["limits"]["contextHighTokens"], 200_000)
                self.assertEqual(hooks.DEFAULT_SESSION_LIMITS["contextHighTokens"], 200_000)
                self.assertEqual(
                    default_pol["limits"]["models"],
                    {
                        "worker": "Gemini Helium (High)",
                        "retry": "Gemini Neon (High)",
                        "sync": "Gemini Helium (Medium)",
                        "handoff": "Orchestrator (Neon)",
                    },
                )

                (dd / "guard-policy.json").write_text(
                    json.dumps({"limits": {"enableAutoHandoff": False, "models": {"handoff": "Gemini Helium (Medium)"}}}),
                    encoding="utf-8",
                )
                merged_pol = guard.load_policy()
                self.assertIs(merged_pol["limits"]["enableAutoHandoff"], False)
                self.assertEqual(merged_pol["limits"]["models"]["handoff"], "Gemini Helium (Medium)")
                self.assertEqual(merged_pol["limits"]["models"]["worker"], "Gemini Helium (High)")
                self.assertEqual(hooks.DEFAULT_SESSION_LIMITS["models"]["handoff"], "Orchestrator (Neon)")

                (dd / "guard-policy.json").write_text(
                    json.dumps({"limits": {"enableAutoHandoff": "bad", "models": {"handoff": "   "}}}),
                    encoding="utf-8",
                )
                invalid_pol = guard.load_policy()
                self.assertIs(invalid_pol["limits"]["enableAutoHandoff"], True)
                self.assertEqual(invalid_pol["limits"]["models"]["handoff"], "Orchestrator (Neon)")

            tp = root / "transcript.jsonl"
            state: dict = {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}
            policy = merged_pol

            # 168K warn with enableAutoHandoff=False -> empty systemMessage, legacy NEW CHAT user_markdown
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 68_000, "cache_read_tokens": 100_000},
            ])
            out_w, _ = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm_w = out_w["injectSteps"][0]["systemMessage"]
            self.assertEqual(sm_w["systemMessage"], "")
            self.assertIn("NEW CHAT (or run /compact)", sm_w["metadata"]["user_markdown"])
            self.assertEqual(state["ctxNotifiedBucket"], "")

            # 284K high -> legacy NEW CHAT systemMessage, debounced
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 84_000, "cache_read_tokens": 200_000},
            ])
            out_h1, ch_h1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm_h1 = out_h1["injectSteps"][0]["systemMessage"]
            self.assertTrue(ch_h1)
            self.assertIn("NEW CHAT", sm_h1["systemMessage"])
            self.assertNotIn("sp-handoff.py", sm_h1["systemMessage"])
            out_h2, ch_h2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(ch_h2)
            self.assertEqual(out_h2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 432K critical -> legacy NEW CHAT systemMessage
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 132_000, "cache_read_tokens": 300_000},
            ])
            out_c, ch_c = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm_c = out_c["injectSteps"][0]["systemMessage"]
            self.assertTrue(ch_c)
            self.assertIn("NEW CHAT", sm_c["systemMessage"])
            self.assertNotIn("sp-handoff.py", sm_c["systemMessage"])

    def test_checkpoint_clears_reads_in_guard_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            target = repo / "app.py"
            target.write_text("print('ok')\n", encoding="utf-8")
            tp = root / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "start"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 30_000, "cache_read_tokens": 20_000},
            ])
            dd = root / "data"
            env = {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}

            def run_g(payload: dict) -> dict:
                proc = run_script("sp-guard.py", [], stdin_data=json.dumps(payload), env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            # Read target -> second read warns
            run_g({
                "hookEventName": "PostToolUse", "conversationId": "cmp1", "lastUserInput": "read",
                "workspacePaths": [str(repo)], "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
            })
            warn_out = run_g({
                "hookEventName": "PreToolUse", "conversationId": "cmp1", "lastUserInput": "read",
                "workspacePaths": [str(repo)], "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
            })
            self.assertIn("Already read", warn_out.get("reason", ""))

            # Append CHECKPOINT -> PreInvocation clears reads and emits compacted 1x critical notice
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "start"},
                {"type": "CHECKPOINT", "content": "summary"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 30_000, "cache_read_tokens": 20_000},
            ])
            pi_out = run_g({
                "hookEventName": "PreInvocation", "conversationId": "cmp1", "lastUserInput": "after",
                "invocationNum": 0, "transcriptPath": str(tp), "workspacePaths": [str(repo)],
            })
            md = pi_out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
            self.assertIn("compacted 1x", md)

            after_out = run_g({
                "hookEventName": "PreToolUse", "conversationId": "cmp1", "lastUserInput": "after",
                "workspacePaths": [str(repo)], "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
            })
            self.assertEqual(after_out, {"decision": "allow"})

    def test_session_start_mcp_check(self) -> None:
        hooks = _load_script("sp_session_hooks_t2", "_sp_session_hooks.py")
        policy = {"limits": {"enableMcpCheck": True, "globalMcpAllowlist": ["cloudflare", "github"]}}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            sp_dir = plugins_dir / "spec-pipeline"
            sp_dir.mkdir(parents=True)

            def mk_mcp(dirname: str, name: str, disabled: bool) -> None:
                d = plugins_dir / dirname
                d.mkdir(parents=True)
                (d / "mcp_config.json").write_text("{}", encoding="utf-8")
                (d / "plugin.json").write_text(json.dumps({"name": name, "disabled": disabled}), encoding="utf-8")

            mk_mcp("site-db", "site-db", True)
            mk_mcp("bar-api", "bar-api", False)
            mk_mcp("cloudflare", "cloudflare", False)
            mk_mcp("github", "github", False)

            ws_decl = root / "ws_decl"
            ws_decl.mkdir()
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: `site-db`, site-api\n", encoding="utf-8")
            out = hooks.handle_session_start({"workspacePaths": [str(ws_decl)]}, policy, sp_dir, False)
            sm = out["injectSteps"][0]["systemMessage"]
            self.assertIn(f"repo={ws_decl.name}", sm["systemMessage"])
            self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
            md = sm["metadata"]["user_markdown"]
            self.assertIn("[site-db](customization://site-db)", md)
            self.assertIn("site-api (not installed)", md)
            self.assertIn("[bar-api](customization://bar-api)", md)
            self.assertNotIn("cloudflare", md)
            self.assertNotIn("github", md)

            # F2: ignore parenthetical prose and inline comments in MCP declaration
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: `site-db` (for local DB) # project note\n", encoding="utf-8")
            self.assertEqual(hooks.parse_declared_mcp_plugins(ws_decl / "AGENTS.md"), ["site-db"])

            # No MCP notice when no MCP: line declared (skeleton still emitted for main session)
            ws_none = root / "ws_none"
            ws_none.mkdir()
            (ws_none / "AGENTS.md").write_text("# Agents\n```md\nMCP: ignored-in-fence\n```\n", encoding="utf-8")
            out_none = hooks.handle_session_start({"workspacePaths": [str(ws_none)]}, policy, sp_dir, False)
            sm_none = out_none["injectSteps"][0]["systemMessage"]
            self.assertNotIn("metadata", sm_none)
            self.assertIn(f"repo={ws_none.name}", sm_none["systemMessage"])
            self.assertLessEqual(len(sm_none["systemMessage"].encode("utf-8")), 600)

            # No MCP notice when aligned (skeleton still emitted for main session)
            (plugins_dir / "site-db" / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (plugins_dir / "bar-api" / "plugin.json").write_text(json.dumps({"name": "bar-api", "disabled": True}), encoding="utf-8")
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: site-db\n", encoding="utf-8")
            out_aligned = hooks.handle_session_start({"workspacePaths": [str(ws_decl)]}, policy, sp_dir, False)
            sm_aligned = out_aligned["injectSteps"][0]["systemMessage"]
            self.assertNotIn("metadata", sm_aligned)
            self.assertIn(f"repo={ws_decl.name}", sm_aligned["systemMessage"])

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

    def test_wave_runner_reports_tokens_used_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: true\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] — T\n- `src/a.py`\n", encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")

            async def fake_agent(*_a, **_kw):
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.py"]}

            def fake_tokens_used():
                return {"input_tokens": 1000, "cache_read_tokens": 5000, "output_tokens": 200, "total_tokens": 6200}

            ns = {
                "args": {"repo_root": str(repo), "plugin_root": str(PLUGIN_ROOT), "auto_commit": "off", "run_final_sync": False, "gate_full": ["true"]},
                "WORKSPACES": (str(repo),),
                "log": lambda *_a: None,
                "phase": lambda *_a: None,
                "agent": fake_agent,
                "tokens_used": fake_tokens_used,
            }
            src = (PLUGIN_ROOT / "scripts" / "sp-wave-runner.py").read_text(encoding="utf-8")
            body_lines = [ln for ln in src.splitlines() if ln.strip() != "from __future__ import annotations"]
            code = "async def __entry():\n" + "\n".join("    " + ln for ln in body_lines) + "\n"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exec(compile(code, "sp-wave-runner.py", "exec"), ns)
                asyncio.run(ns["__entry"]())
            report = json.loads(buf.getvalue())
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(report["tokensUsed"]["total_tokens"], 6200)

    def test_sp_preflight_cli_mcp_stage_override_required_files_and_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            fake_sp = plugins_dir / "spec-pipeline"
            fake_sp.mkdir(parents=True)

            def mk_mcp(dirname: str, name: str, disabled: bool) -> None:
                d = plugins_dir / dirname
                d.mkdir(parents=True)
                (d / "mcp_config.json").write_text("{}", encoding="utf-8")
                (d / "plugin.json").write_text(json.dumps({"name": name, "disabled": disabled}), encoding="utf-8")

            mk_mcp("site-db", "site-db", True)
            mk_mcp("site-hostinger", "site-hostinger", True)
            mk_mcp("other-client", "other-client", False)
            mk_mcp("cloudflare", "cloudflare", False)

            repo = root / "client_app"
            (repo / "src").mkdir(parents=True)
            (repo / "docs").mkdir(parents=True)
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text(
                "# Agents\n**MCP:** `site-db`\nRequired-Files: .env.local, app/(auth)/page.tsx, ../escape, /etc/passwd\n",
                encoding="utf-8",
            )
            (repo / "app" / "(auth)").mkdir(parents=True)
            (repo / "app" / "(auth)" / "page.tsx").write_text("export default 1;\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text(
                "## Stage-1 [ ] - Setup\nMCP: site-hostinger\n- `src/app.py`\n",
                encoding="utf-8",
            )

            # PF-4: symlink escaping repo_root must not count as existing
            outside = root / "outside_secret"
            outside.write_text("HOST_SECRET\n", encoding="utf-8")
            (repo / ".env.local").symlink_to(outside)

            proc = run_script(
                "sp-preflight.py",
                [str(repo), "--stage", "Stage-1", "--plugin-root", str(fake_sp), "--strict"],
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("sp-preflight: WARN", proc.stdout)
            self.assertIn("[site-db](customization://site-db)", proc.stdout)
            self.assertIn("[site-hostinger](customization://site-hostinger)", proc.stdout)
            self.assertIn("[other-client](customization://other-client)", proc.stdout)
            self.assertNotIn("cloudflare", proc.stdout)
            self.assertIn("MISSING: .env.local", proc.stdout)
            self.assertNotIn("app/(auth)/page.tsx", proc.stdout)
            self.assertNotIn("escape", proc.stdout)
            self.assertNotIn("/etc/passwd", proc.stdout)
            self.assertIn("Gate-Full=NONE", proc.stdout)

            # Fix all issues -> READY and --strict exits 0
            (repo / ".env.local").unlink()
            (plugins_dir / "site-db" / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (plugins_dir / "site-hostinger" / "plugin.json").write_text(json.dumps({"name": "site-hostinger", "disabled": False}), encoding="utf-8")
            (plugins_dir / "other-client" / "plugin.json").write_text(json.dumps({"name": "other-client", "disabled": True}), encoding="utf-8")
            (repo / ".env.local").write_text("SECRET=never_read\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text(
                "# Agents\n**MCP:** `site-db`\nRequired-Files: .env.local, app/(auth)/page.tsx\nGate-Fast: `true`\nGate-Full: `true`\n",
                encoding="utf-8",
            )
            proc_ok = run_script(
                "sp-preflight.py",
                [str(repo), "--stage", "Stage-1", "--plugin-root", str(fake_sp), "--strict"],
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            self.assertIn("sp-preflight: READY", proc_ok.stdout)
            self.assertNotIn("never_read", proc_ok.stdout)

    def test_pre_invocation_preflight_on_sp_commands_silent_when_ready(self) -> None:
        hooks = _load_script("sp_session_hooks_pf", "_sp_session_hooks.py")
        policy = {"limits": {
            "contextWindowTokens": 500_000,
            "contextWarnTokens": 120_000,
            "contextHighTokens": 200_000,
            "contextCriticalTokens": 400_000,
            "enableContextNotice": True,
            "enablePreflightCheck": True,
            "globalMcpAllowlist": ["cloudflare", "github"],
        }}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            fake_sp = plugins_dir / "spec-pipeline"
            fake_sp.mkdir(parents=True)
            d = plugins_dir / "site-db"
            d.mkdir(parents=True)
            (d / "mcp_config.json").write_text("{}", encoding="utf-8")
            (d / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": True}), encoding="utf-8")

            repo = root / "repo"
            repo.mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nMCP: site-db\nRequired-Files: .env.local\n", encoding="utf-8")
            tp = root / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "/sp-build Stage-1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 20_000, "cache_read_tokens": 10_000},
            ])
            state: dict = {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}

            # Regular non-/sp-* message and negated mention: no Pre-Flight trigger
            out_reg, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "don't run /sp-build yet", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            self.assertEqual(out_reg, {})

            # /sp-build Stage-1 with disabled MCP & missing .env.local -> emits Pre-Flight notice
            out_pf, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            sm = out_pf["injectSteps"][0]["systemMessage"]
            self.assertIn("**Pre-Flight check (/sp-build Stage-1):**", sm["metadata"]["user_markdown"])
            self.assertIn("[site-db](customization://site-db)", sm["metadata"]["user_markdown"])
            self.assertIn("Missing files: .env.local", sm["metadata"]["user_markdown"])
            self.assertIn("Pre-Flight check found readiness issues", sm["systemMessage"])

            # Combined with Context >= 120K -> merges into 1 injectSteps entry
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "/sp-build Stage-1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 60_000, "cache_read_tokens": 90_000},
            ])
            out_both, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            self.assertEqual(len(out_both["injectSteps"]), 1)
            both_md = out_both["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
            self.assertIn("Context: 150K / 500K (30%", both_md)
            self.assertIn("**Pre-Flight check (/sp-build Stage-1):**", both_md)

            # Ready state (<120K, MCP enabled, file exists) -> silent
            (d / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (repo / ".env.local").write_text("OK=1\n", encoding="utf-8")
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "/sp-build Stage-1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 20_000, "cache_read_tokens": 10_000},
            ])
            out_ready, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            self.assertEqual(out_ready, {})

    def test_global_mcp_guard_status_check(self) -> None:
        hooks = _load_script("sp_session_hooks_gg", "_sp_session_hooks.py")
        policy = {"limits": {"enableMcpCheck": True, "enablePreflightCheck": True, "globalMcpAllowlist": ["cloudflare"]}}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_sp = root / "plugins" / "spec-pipeline"
            fake_sp.mkdir(parents=True)
            repo = root / "repo"
            repo.mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nGate-Fast: `true`\nGate-Full: `true`\n", encoding="utf-8")
            hooks_file = root / "hooks.json"

            # Missing hooks.json -> not_configured, no user_markdown alert
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "not_configured")
            ss_missing = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            self.assertNotIn("metadata", ss_missing["injectSteps"][0]["systemMessage"])
            self.assertIn(f"repo={repo.name}", ss_missing["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Enabled -> no user_markdown alert on SessionStart, READY + ENABLED in sp-preflight
            hooks_file.write_text(json.dumps({"mcp-readonly-guard": {"enabled": True}}), encoding="utf-8")
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "enabled")
            ss_enabled = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            self.assertNotIn("metadata", ss_enabled["injectSteps"][0]["systemMessage"])
            ok_proc = run_script("sp-preflight.py", [str(repo), "--plugin-root", str(fake_sp), "--strict"])
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertIn("Global Guard: ENABLED (mcp-readonly-guard)", ok_proc.stdout)

            # Disabled -> SessionStart user_markdown warning + skeleton, PreInvocation warning, sp-preflight WARN exit 1
            hooks_file.write_text(json.dumps({"mcp-readonly-guard": {"enabled": False}}), encoding="utf-8")
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "disabled")
            ss_out = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            sm = ss_out["injectSteps"][0]["systemMessage"]
            self.assertIn(f"repo={repo.name}", sm["systemMessage"])
            self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
            self.assertIn("DISABLED", sm["metadata"]["user_markdown"])
            pi_out, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}, False, fake_sp,
            )
            self.assertIn("DISABLED", pi_out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"])
            warn_proc = run_script("sp-preflight.py", [str(repo), "--plugin-root", str(fake_sp), "--strict"])
            self.assertEqual(warn_proc.returncode, 1, warn_proc.stdout + warn_proc.stderr)
            self.assertIn("Global Guard: DISABLED (mcp-readonly-guard)", warn_proc.stdout)

    def test_session_start_skeleton_includes_valid_project_code(self) -> None:
        hooks = _load_script("sp_session_hooks_code", "_sp_session_hooks.py")
        policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0, "heavyPluginSkillThreshold": 99}}
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo"
            repo.mkdir()
            fake_sp = Path(td) / "sp"
            fake_sp.mkdir()

            (repo / "AGENTS.md").write_text("# Agents\n- **Project-Code:** `SP`\n", encoding="utf-8")
            ss_ok = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            msg_ok = ss_ok["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("code=SP", msg_ok)
            self.assertLessEqual(len(msg_ok.encode("utf-8")), 600)

            (repo / "AGENTS.md").write_text("# Agents\nProject-Code: bad-code\n", encoding="utf-8")
            ss_bad = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            msg_bad = ss_bad["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertNotIn("code=", msg_bad)

    def test_tracker_plan_header_warning_in_sp_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            # No tracker markers and no git remote -> no warning
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Work\n", encoding="utf-8")
            plain = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
            self.assertNotIn("Task: #<N>", plain.stdout)

            # Tracker-Deploy triggers warning when Task: #<N> missing
            (repo / "AGENTS.md").write_text("# Agents\n- **Tracker-Deploy:** `standard`\n", encoding="utf-8")
            missing = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(missing.returncode, 0, missing.stdout + missing.stderr)
            self.assertIn("sp-verify: PASS", missing.stdout)
            self.assertIn("Tracker-Deploy (standard)", missing.stdout)

            # Tracker-Repo triggers warning when Task: #<N> missing
            (repo / "AGENTS.md").write_text("# Agents\n- **Tracker-Repo:** `acme/demo`\n", encoding="utf-8")
            missing_repo = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(missing_repo.returncode, 0, missing_repo.stdout + missing_repo.stderr)
            self.assertIn("Tracker-Repo (acme/demo)", missing_repo.stdout)

            # Task: #42 clears warning
            (repo / "docs" / "PLAN.md").write_text("# Task Plan: #42\nTask: #42\n\n## Stage-1 [ ] Work\n", encoding="utf-8")
            present = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(present.returncode, 0, present.stdout + present.stderr)
            self.assertIn("sp-verify: PASS", present.stdout)
            self.assertNotIn("Task: #<N>", present.stdout)

            # GitHub origin remote triggers warning when AGENTS.md omits tracker keys
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Work\n", encoding="utf-8")
            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/acme/demo.git"], check=True)
            origin_warn = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(origin_warn.returncode, 0, origin_warn.stdout + origin_warn.stderr)
            self.assertIn("GitHub origin remote", origin_warn.stdout)

    def test_sp_tasks_cli_filter_dedup_add_update_ship_and_rest_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mock_path = root / "issues.json"
            mock_path.write_text(json.dumps([
                {
                    "number": 10,
                    "title": "Clean up woodmart-child functions.php",
                    "state": "OPEN",
                    "labels": [{"name": "P1"}, {"name": "status:in-progress"}, {"name": "owner:manual"}],
                    "body": "Ref: Stage-23\nDue: 2026-12-30\nLegacy-ID: PMOTK-02\n\nTrim legacy hooks.",
                    "url": "https://github.com/acme/demo/issues/10",
                    "updatedAt": "2026-12-20T10:00:00Z",
                },
                {
                    "number": 11,
                    "title": "Verify checkout on staging",
                    "state": "OPEN",
                    "labels": [{"name": "P0"}, {"name": "status:staging"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-24\n\nCheck cart totals.",
                    "url": "https://github.com/acme/demo/issues/11",
                    "updatedAt": "2026-12-21T10:00:00Z",
                },
                {
                    "number": 5,
                    "title": "Old closed migration",
                    "state": "CLOSED",
                    "labels": [{"name": "P2"}, {"name": "owner:manual"}],
                    "body": "Ref: Stage-1\n\nCompleted migration.",
                    "url": "https://github.com/acme/demo/issues/5",
                    "updatedAt": "2026-09-01T10:00:00Z",
                },
            ]), encoding="utf-8")

            # Repo with Tracker-Deploy: manual-staging-prod and SSH GitHub origin
            repo_manual = root / "repo_manual"
            repo_manual.mkdir()
            (repo_manual / "AGENTS.md").write_text("# Agents\n- **Tracker-Deploy:** `manual-staging-prod`\n", encoding="utf-8")
            subprocess.run(["git", "init", str(repo_manual)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_manual), "remote", "add", "origin", "git@github.com:acme/manual.git"], check=True)

            # Repo with Tracker-Repo override and standard deploy
            repo_std = root / "repo_std"
            repo_std.mkdir()
            (repo_std / "AGENTS.md").write_text("# Agents\n- **Tracker-Repo:** `acme/standard`\n- **Tracker-Deploy:** `standard`\n", encoding="utf-8")

            # Repo with valid Project-Code: SP
            repo_code = root / "repo_code"
            repo_code.mkdir()
            (repo_code / "AGENTS.md").write_text(
                "# Agents\n- **Tracker-Repo:** `acme/coded`\n- **Project-Code:** `SP`\n", encoding="utf-8"
            )

            # list hides closed by default and filters by priority/owner/status
            p_list = run_script("sp-tasks.py", ["--repo", str(repo_manual), "--mock-data", str(mock_path), "list"])
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            self.assertIn("repo=acme/manual shown=2/2 hiddenDone=1", p_list.stdout)
            self.assertIn("#10 | P1 | In Progress | Manual |", p_list.stdout)
            self.assertNotIn("#5 |", p_list.stdout)

            p_list_code = run_script("sp-tasks.py", ["--repo", str(repo_code), "--mock-data", str(mock_path), "list"])
            self.assertEqual(p_list_code.returncode, 0, p_list_code.stderr)
            self.assertIn("repo=acme/coded code=SP shown=2/2 hiddenDone=1", p_list_code.stdout)

            p_list_all = run_script("sp-tasks.py", ["--repo", str(repo_std), "--mock-data", str(mock_path), "list", "--all"])
            self.assertEqual(p_list_all.returncode, 0, p_list_all.stderr)
            self.assertIn("repo=acme/standard shown=3/3 hiddenDone=0", p_list_all.stdout)
            self.assertNotIn("code=", p_list_all.stdout)
            self.assertIn("#5 | P2 | Done | Manual |", p_list_all.stdout)

            p_list_filt = run_script("sp-tasks.py", ["--repo", str(repo_std), "--mock-data", str(mock_path), "list", "--priority", "P0", "--owner", "Agent"])
            self.assertEqual(p_list_filt.returncode, 0, p_list_filt.stderr)
            self.assertIn("shown=1/1", p_list_filt.stdout)
            self.assertIn("#11 |", p_list_filt.stdout)

            # get accepts #10 or 10 and parses body meta
            p_get = run_script("sp-tasks.py", ["--repo", str(repo_std), "--mock-data", str(mock_path), "get", "#10"])
            self.assertEqual(p_get.returncode, 0, p_get.stderr)
            rec10 = json.loads(p_get.stdout)
            self.assertEqual(rec10["taskId"], "#10")
            self.assertEqual(rec10["ref"], "Stage-23")
            self.assertEqual(rec10["due"], "2026-12-30")
            self.assertEqual(rec10["legacyId"], "PMOTK-02")
            self.assertEqual(rec10["notes"], "Trim legacy hooks.")
            self.assertEqual(rec10["projectCode"], "")

            p_get_code = run_script("sp-tasks.py", ["--repo", str(repo_code), "--mock-data", str(mock_path), "get", "#10"])
            self.assertEqual(p_get_code.returncode, 0, p_get_code.stderr)
            self.assertEqual(json.loads(p_get_code.stdout)["projectCode"], "SP")

            # check-dup matches across open + closed and emits repoIndex
            p_dup = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--mock-data", str(mock_path),
                "check-dup", "--title", "Cleanup functions.php", "--ref", "Stage-1", "--out-index",
            ])
            self.assertEqual(p_dup.returncode, 0, p_dup.stderr)
            dup_data = json.loads(p_dup.stdout)
            matched_ids = {m["taskId"] for m in dup_data["matches"]}
            self.assertIn("#10", matched_ids)
            self.assertIn("#5", matched_ids)
            self.assertEqual(len(dup_data["repoIndex"]), 3)

            # prepare-add is read-only and returns labels + command
            p_padd = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--mock-data", str(mock_path),
                "prepare-add", "--title", "Add rate limit", "--priority", "P0", "--owner", "Agent", "--out-index",
            ])
            self.assertEqual(p_padd.returncode, 0, p_padd.stderr)
            padd = json.loads(p_padd.stdout)
            self.assertEqual(padd["repo"], "acme/standard")
            self.assertEqual(padd["labels"], ["P0", "owner:agent"])
            self.assertIn("sp-tasks.py --repo-slug acme/standard add", padd["command"])

            # Fake gh stub recording calls + simulating GraphQL 403 on write when SP_FAIL_GQL=1
            gh_log = root / "gh_calls.jsonl"
            fake_gh = root / "fake_gh.py"
            _write_exe(fake_gh, (
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "stdin_data = sys.stdin.read() if not sys.stdin.isatty() and '--input' in args else ''\n"
                "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({'args': args, 'stdin': stdin_data}) + '\\n')\n"
                "if args[:2] == ['issue', 'list']:\n"
                "    print(open(os.environ['GH_MOCK'], encoding='utf-8').read())\n"
                "elif args[:2] == ['issue', 'view']:\n"
                "    num = int(args[2])\n"
                "    items = json.load(open(os.environ['GH_MOCK'], encoding='utf-8'))\n"
                "    print(json.dumps(next(i for i in items if i['number'] == num)))\n"
                "elif args[:2] == ['issue', 'create']:\n"
                "    if os.environ.get('SP_FAIL_GQL') == '1':\n"
                "        sys.stderr.write('GraphQL: HTTP 403 Forbidden\\n')\n"
                "        sys.exit(1)\n"
                "    print('https://github.com/acme/standard/issues/99')\n"
                "elif args[:3] == ['api', '-X', 'POST'] and args[3].endswith('/issues'):\n"
                "    print(json.dumps({'number': 100, 'html_url': 'https://github.com/acme/standard/issues/100'}))\n"
                "elif args[:2] in (['issue', 'edit'], ['issue', 'close'], ['issue', 'reopen'], ['label', 'create']):\n"
                "    if os.environ.get('SP_FAIL_GQL') == '1' and args[:2] == ['issue', 'close']:\n"
                "        sys.stderr.write('HTTP 403 GraphQL write blocked\\n')\n"
                "        sys.exit(1)\n"
                "    print('ok')\n"
                "elif args[:3] == ['api', '-X', 'PATCH']:\n"
                "    print(json.dumps({'ok': True}))\n"
                "else:\n"
                "    sys.stderr.write('unexpected: ' + repr(args))\n"
                "    sys.exit(2)\n"
            ))

            env_cli = {**os.environ, "GH_LOG": str(gh_log), "GH_MOCK": str(mock_path), "SP_GH_BIN": str(fake_gh)}
            # init-labels
            p_lbl = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "init-labels"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_lbl.returncode, 0, p_lbl.stderr)
            self.assertEqual(len(json.loads(p_lbl.stdout)["labels"]), 9)

            # add (CLI path)
            p_add = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std),
                 "add", "--title", "Add rate limit", "--priority", "P1", "--owner", "Agent"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_add.returncode, 0, p_add.stderr)
            add_res = json.loads(p_add.stdout)
            self.assertEqual(add_res["taskId"], "#99")
            self.assertEqual(add_res["via"], "cli")

            # add (GraphQL 403 -> REST fallback)
            env_rest = {**env_cli, "SP_FAIL_GQL": "1"}
            p_add_rest = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std),
                 "add", "--title", "REST fallback task", "--priority", "P0", "--owner", "Manual", "--notes", "Line 1\nLine 2"],
                capture_output=True, text=True, env=env_rest, check=False,
            )
            self.assertEqual(p_add_rest.returncode, 0, p_add_rest.stderr)
            add_rest = json.loads(p_add_rest.stdout)
            self.assertEqual(add_rest["taskId"], "#100")
            self.assertEqual(add_rest["via"], "rest")

            # update --ship manual-staging-prod keeps In Progress / Staging open
            p_ship_m1 = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_manual), "update", "10", "--ship"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_ship_m1.returncode, 0, p_ship_m1.stderr)
            m1 = json.loads(p_ship_m1.stdout)
            self.assertEqual(m1["state"], "OPEN")
            self.assertEqual(m1["status"], "In Progress")

            p_ship_m2 = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_manual), "update", "#11", "--ship"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_ship_m2.returncode, 0, p_ship_m2.stderr)
            m2 = json.loads(p_ship_m2.stdout)
            self.assertEqual(m2["state"], "OPEN")
            self.assertEqual(m2["status"], "Staging")

            # update --ship standard closes issue and removes status:* (with REST 403 fallback)
            p_ship_s = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "update", "10", "--ship"],
                capture_output=True, text=True, env=env_rest, check=False,
            )
            self.assertEqual(p_ship_s.returncode, 0, p_ship_s.stderr)
            s_res = json.loads(p_ship_s.stdout)
            self.assertEqual(s_res["state"], "CLOSED")
            self.assertEqual(s_res["status"], "Done")
            self.assertIn("status:in-progress", s_res["removeLabels"])
            self.assertEqual(s_res["via"], "rest")

            # close removes status:* labels
            p_cls = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "close", "11"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_cls.returncode, 0, p_cls.stderr)
            cls_res = json.loads(p_cls.stdout)
            self.assertEqual(cls_res["state"], "CLOSED")
            self.assertIn("status:staging", cls_res["removeLabels"])

            # import dry-run vs --apply
            plan_file = root / "PLAN.md"
            plan_file.write_text(
                "# Plan\n\n## Stage-1 [ ] Old closed migration\n\n## Stage-2 [ ] Build billing export\n",
                encoding="utf-8",
            )
            p_imp_dry = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "import", "--plan", str(plan_file)],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_imp_dry.returncode, 0, p_imp_dry.stderr)
            imp_dry = json.loads(p_imp_dry.stdout)
            self.assertEqual(imp_dry["mode"], "dry-run")
            self.assertEqual(len(imp_dry["skippedDuplicates"]), 1)
            self.assertEqual(len(imp_dry["toCreate"]), 1)

            p_imp_app = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "import", "--plan", str(plan_file), "--apply"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_imp_app.returncode, 0, p_imp_app.stderr)
            imp_app = json.loads(p_imp_app.stdout)
            self.assertEqual(imp_app["mode"], "apply")
            self.assertEqual(len(imp_app["created"]), 1)

    def test_autopilot_commit_off_in_agents_skips_wip_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "staging", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "- **Autopilot-Commit:** `off`\n"
                "- **Gate-Fast:** `true`\n"
                "- **Gate-Full:** `true`\n",
                encoding="utf-8",
            )
            (repo / "app.php").write_text("<?php\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
            before_count = subprocess.run(
                ["git", "-C", str(repo), "rev-list", "--count", "HEAD"],
                check=True, capture_output=True, text=True,
            ).stdout.strip()

            (repo / "app.php").write_text("<?php echo 1;\n", encoding="utf-8")
            res = waves.maybe_wip_commit(repo, "Stage-1", "test commit off", "auto")
            self.assertEqual(res["status"], "skipped")
            self.assertIn("Autopilot-Commit", res["reason"])
            after_count = subprocess.run(
                ["git", "-C", str(repo), "rev-list", "--count", "HEAD"],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            self.assertEqual(before_count, after_count)

            pf = run_script("sp-preflight.py", [str(repo)])
            self.assertEqual(pf.returncode, 0, pf.stdout + pf.stderr)
            self.assertIn("auto-commit=off (AGENTS.md)", pf.stdout)

    def test_sp_tasks_update_preserves_legacy_id_and_supports_description_alias(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mock_path = root / "issues.json"
            mock_path.write_text(json.dumps([
                {
                    "number": 7,
                    "title": "Initial task",
                    "state": "OPEN",
                    "labels": [{"name": "P1"}, {"name": "status:in-progress"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-1\nLegacy-ID: PMOTK-01\n\nOld desc",
                    "url": "https://github.com/acme/demo/issues/7",
                    "updatedAt": "2026-12-20T10:00:00Z",
                },
            ]), encoding="utf-8")
            gh_log = root / "gh_calls.jsonl"
            fake_gh = root / "fake_gh.py"
            _write_exe(fake_gh, (
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(args) + '\\n')\n"
                "if args[:2] == ['issue', 'view']:\n"
                "    print(json.dumps(json.load(open(os.environ['GH_MOCK'], encoding='utf-8'))[0]))\n"
                "elif args[:2] == ['issue', 'edit']:\n"
                "    print('ok')\n"
                "else:\n"
                "    sys.exit(2)\n"
            ))
            env = {**os.environ, "GH_LOG": str(gh_log), "GH_MOCK": str(mock_path), "SP_GH_BIN": str(fake_gh)}
            p = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo-slug", "acme/demo",
                 "update", "7", "--description", "Updated text"],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines()]
            edit_call = next(c for c in calls if c[:2] == ["issue", "edit"])
            body_val = edit_call[edit_call.index("--body") + 1]
            self.assertIn("Legacy-ID: PMOTK-01", body_val)
            self.assertIn("Ref: Stage-1", body_val)
            self.assertIn("Updated text", body_val)

    def test_sp_tasks_sandbox_pipe_meta_emit_gh_and_auth_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_std = root / "repo_std"
            repo_std.mkdir()
            (repo_std / "AGENTS.md").write_text(
                "# Agents\n- **Tracker-Repo:** `acme/standard`\n"
                "- **Tracker-Deploy:** `standard`\n- **Project-Code:** `SP`\n",
                encoding="utf-8",
            )
            repo_manual = root / "repo_manual"
            repo_manual.mkdir()
            (repo_manual / "AGENTS.md").write_text(
                "# Agents\n- **Tracker-Repo:** `acme/manual`\n- **Tracker-Deploy:** `manual-staging-prod`\n",
                encoding="utf-8",
            )
            issue10 = {
                "number": 10,
                "title": "Trim hooks",
                "state": "OPEN",
                "labels": [{"name": "P1"}, {"name": "status:in-progress"}, {"name": "owner:manual"}],
                "body": "Ref: Stage-23\nDue: 2026-12-30\nLegacy-ID: PMOTK-02\n\nTrim legacy hooks.",
                "url": "https://github.com/acme/standard/issues/10",
                "updatedAt": "2026-12-20T10:00:00Z",
            }
            issues_list = [
                issue10,
                {
                    "number": 11,
                    "title": "Staging task",
                    "state": "OPEN",
                    "labels": [{"name": "P0"}, {"name": "status:staging"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-2\n\nReady for prod.",
                    "url": "https://github.com/acme/standard/issues/11",
                    "updatedAt": "2026-12-21T10:00:00Z",
                },
                {
                    "number": 5,
                    "title": "Old closed migration",
                    "state": "CLOSED",
                    "labels": [{"name": "P2"}, {"name": "owner:manual"}],
                    "body": "Ref: Stage-1\n\nDone.",
                    "url": "https://github.com/acme/standard/issues/5",
                    "updatedAt": "2026-09-01T10:00:00Z",
                },
            ]
            list_json = json.dumps(issues_list)
            single_json = json.dumps(issue10)
            missing_gh = str(root / "nonexistent_gh")

            # meta returns repo/deploy/code/commands with zero gh invocation
            p_meta = run_script("sp-tasks.py", ["--repo", str(repo_std), "--gh-bin", missing_gh, "meta"])
            self.assertEqual(p_meta.returncode, 0, p_meta.stderr)
            meta = json.loads(p_meta.stdout)
            self.assertEqual(meta["repo"], "acme/standard")
            self.assertEqual(meta["deployMode"], "standard")
            self.assertEqual(meta["projectCode"], "SP")
            self.assertEqual(meta["ghBin"], missing_gh)
            self.assertIn("issue list", meta["listOpenCmd"])
            self.assertIn("--state all", meta["listAllCmd"])
            self.assertIn("issue view", meta["viewCmdTemplate"])

            # Piped --input - reads for list, get (single dict), and prepare-add
            p_list = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "list"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            self.assertIn("repo=acme/standard code=SP shown=2/2 hiddenDone=1", p_list.stdout)

            p_get = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "get", "#10"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_get.returncode, 0, p_get.stderr)
            rec = json.loads(p_get.stdout)
            self.assertEqual(rec["taskId"], "#10")
            self.assertEqual(rec["projectCode"], "SP")
            self.assertEqual(rec["legacyId"], "PMOTK-02")

            p_padd = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-",
                 "prepare-add", "--title", "Add rate limit", "--priority", "P0", "--owner", "Agent"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_padd.returncode, 0, p_padd.stderr)
            padd = json.loads(p_padd.stdout)
            self.assertIn("sp-tasks.py --repo-slug acme/standard add", padd["command"])
            self.assertIn("issue create", padd["ghCommand"])
            self.assertIn("api -X POST", padd["restFallback"]["command"])

            # --emit-gh write plans with zero gh invocations
            p_lbl = run_script("sp-tasks.py", ["--repo", str(repo_std), "--gh-bin", missing_gh, "--emit-gh", "init-labels"])
            self.assertEqual(p_lbl.returncode, 0, p_lbl.stderr)
            lbl_data = json.loads(p_lbl.stdout)
            self.assertEqual(lbl_data["mode"], "emit-gh")
            self.assertEqual(len(lbl_data["commands"]), 9)
            self.assertIn("label create", lbl_data["commands"][0]["command"])
            self.assertIn("api -X POST", lbl_data["commands"][0]["restFallback"]["command"])

            p_add = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--gh-bin", missing_gh, "--emit-gh",
                "add", "--title", "New", "--priority", "P0", "--owner", "Agent", "--ref", "Stage-1", "--notes", "Body",
            ])
            self.assertEqual(p_add.returncode, 0, p_add.stderr)
            add_data = json.loads(p_add.stdout)
            self.assertEqual(add_data["mode"], "emit-gh")
            self.assertIn("issue create", add_data["commands"][0]["command"])
            self.assertIn("--label P0", add_data["commands"][0]["command"])
            self.assertIn("api -X POST", add_data["commands"][0]["restFallback"]["command"])

            p_ship_std = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "update", "10", "--ship"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ship_std.returncode, 0, p_ship_std.stderr)
            ship_std = json.loads(p_ship_std.stdout)
            self.assertEqual(ship_std["state"], "CLOSED")
            self.assertEqual(ship_std["status"], "Done")
            self.assertIn("status:in-progress", ship_std["removeLabels"])
            joined_std = "\n".join(c["command"] for c in ship_std["commands"])
            self.assertIn("issue edit", joined_std)
            self.assertIn("issue close", joined_std)
            self.assertIn("api -X PATCH", ship_std["restFallback"]["command"])

            p_ship_man = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_manual), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "update", "10", "--ship"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ship_man.returncode, 0, p_ship_man.stderr)
            ship_man = json.loads(p_ship_man.stdout)
            self.assertEqual(ship_man["state"], "OPEN")
            self.assertEqual(ship_man["status"], "In Progress")
            self.assertTrue(ship_man["noOp"])
            self.assertEqual(ship_man["commands"], [])

            p_upd_desc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "update", "10", "--description", "Updated"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_upd_desc.returncode, 0, p_upd_desc.stderr)
            upd_desc = json.loads(p_upd_desc.stdout)
            self.assertIn("Legacy-ID: PMOTK-02", "\n".join(c["command"] for c in upd_desc["commands"]))

            p_cls = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "close", "11"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_cls.returncode, 0, p_cls.stderr)
            cls_data = json.loads(p_cls.stdout)
            self.assertEqual(cls_data["state"], "CLOSED")
            self.assertIn("status:staging", cls_data["removeLabels"])
            joined_cls = "\n".join(c["command"] for c in cls_data["commands"])
            self.assertIn("issue edit", joined_cls)
            self.assertIn("issue close", joined_cls)

            plan_file = root / "PLAN.md"
            plan_file.write_text("# Plan\n\n## Stage-1 [ ] Old closed migration\n\n## Stage-9 [ ] Build billing export\n", encoding="utf-8")
            p_imp = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "import", "--plan", str(plan_file), "--apply"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_imp.returncode, 0, p_imp.stderr)
            imp_data = json.loads(p_imp.stdout)
            self.assertEqual(imp_data["mode"], "emit-gh")
            self.assertEqual(len(imp_data["skippedDuplicates"]), 1)
            self.assertEqual(len(imp_data["commands"]), 1)
            self.assertIn("Build billing export", imp_data["commands"][0]["command"])

            # Auth-error diagnostic mentions GH_TOKEN, --input -, and --emit-gh
            fake_noauth = root / "fake_gh_noauth.py"
            _write_exe(fake_noauth, "import sys\nsys.stderr.write('To get started with GitHub CLI, please run: gh auth login\\n')\nsys.exit(1)\n")
            p_noauth = run_script("sp-tasks.py", ["--repo", str(repo_std), "--gh-bin", str(fake_noauth), "list"])
            self.assertNotEqual(p_noauth.returncode, 0)
            self.assertIn("GH_TOKEN", p_noauth.stderr)
            self.assertIn("--input -", p_noauth.stderr)
            self.assertIn("--emit-gh", p_noauth.stderr)

            # Sibling migrate-sheets-to-github.py: --sheets-json/--github-json/--emit-gh + gsheets auth hint
            sheets_json = root / "sheets.json"
            sheets_json.write_text(json.dumps({
                "Tasks": [
                    ["Task ID", "Project", "Task", "Priority", "Status", "Owner", "Ref", "Notes", "Due Date", "Updated"],
                    ["DEMO-01", "DEMO", "Already migrated", "P1", "To Do", "Agent", "", "", "", ""],
                    ["DEMO-02", "DEMO", "Needs migration", "P0", "In Progress", "Manual", "Stage-2", "Notes", "", ""],
                ],
            }), encoding="utf-8")
            gh_json = root / "gh.json"
            gh_json.write_text(json.dumps([
                {"number": 1, "title": "Already migrated", "state": "OPEN", "labels": [], "body": "Legacy-ID: DEMO-01"},
            ]), encoding="utf-8")
            p_mig = run_script("migrate-sheets-to-github.py", [
                "--project", "DEMO", "--repo", "acme/demo",
                "--sheets-json", str(sheets_json), "--github-json", str(gh_json),
                "--gh-bin", missing_gh, "--emit-gh",
            ])
            self.assertEqual(p_mig.returncode, 0, p_mig.stderr)
            mig = json.loads(p_mig.stdout)
            self.assertEqual(mig["mode"], "emit-gh")
            self.assertEqual(len(mig["initLabelCommands"]), 9)
            self.assertEqual(len(mig["issueCommands"]), 1)
            self.assertEqual([x["legacyId"] for x in mig["skippedExisting"]], ["DEMO-01"])

            bin_dir = root / "fake_bin"
            bin_dir.mkdir()
            fake_gsheets = bin_dir / "gsheets"
            _write_exe(fake_gsheets, "import sys\nsys.stderr.write('needs authentication: run gsheets auth login\\n')\nsys.exit(1)\n")
            cfg_path = root / "tracker.json"
            cfg_path.write_text(json.dumps({"spreadsheetId": "SID123", "sheets": {"tasks": "Tasks"}}), encoding="utf-8")
            env_gs = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
            p_gs_err = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "migrate-sheets-to-github.py"),
                 "--project", "DEMO", "--repo", "acme/demo", "--config", str(cfg_path),
                 "--github-json", str(gh_json), "--emit-gh"],
                capture_output=True, text=True, env=env_gs, check=False,
            )
            self.assertNotEqual(p_gs_err.returncode, 0)
            self.assertIn("gsheets readonly read", p_gs_err.stderr)
            self.assertIn("--sheets-json", p_gs_err.stderr)

    def test_migrate_sheets_to_github_dry_run_apply_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sheets_mock = root / "sheets.json"
            sheets_mock.write_text(json.dumps({
                "Tasks": [
                    ["Task ID", "Project", "Task", "Priority", "Status", "Owner", "Ref", "Notes", "Due Date", "Updated"],
                    ["DEMO-01", "DEMO", "Already migrated task", "P1", "To Do", "Agent", "Stage-1", "Old note", "", "2026-12-20"],
                    ["DEMO-02", "DEMO", "Open task to migrate", "P0", "In Progress", "Manual", "Stage-2", "Migrate me", "2027-01-15", "2026-12-22"],
                    ["DEMO-03", "DEMO", "Completed task", "P2", "Done", "Agent", "Stage-3", "Finished", "", "2026-12-01"],
                    ["OTHER-01", "OTHER", "Other project task", "P1", "To Do", "Agent", "", "", "", "2026-12-22"],
                ],
            }), encoding="utf-8")
            gh_mock = root / "gh_existing.json"
            gh_mock.write_text(json.dumps([
                {
                    "number": 1,
                    "title": "Already migrated task",
                    "state": "OPEN",
                    "labels": [{"name": "P1"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-1\nLegacy-ID: DEMO-01\n\nOld note",
                    "url": "https://github.com/acme/demo/issues/1",
                },
            ]), encoding="utf-8")

            gh_log = root / "migrate_gh.jsonl"
            fake_gh = root / "fake_gh.py"
            _write_exe(fake_gh, (
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(args) + '\\n')\n"
                "if args[:2] == ['label', 'create']:\n"
                "    print('ok')\n"
                "elif args[:2] == ['issue', 'create']:\n"
                "    n = int(open(os.environ['GH_SEQ']).read()) if os.path.exists(os.environ['GH_SEQ']) else 20\n"
                "    open(os.environ['GH_SEQ'], 'w').write(str(n + 1))\n"
                "    print(f'https://github.com/acme/demo/issues/{n}')\n"
                "elif args[:2] == ['issue', 'close']:\n"
                "    print('ok')\n"
                "else:\n"
                "    sys.exit(2)\n"
            ))
            seq_file = root / "seq.txt"
            env = {**os.environ, "GH_LOG": str(gh_log), "GH_SEQ": str(seq_file)}
            base_args = [
                sys.executable, "-B", str(SCRIPTS_DIR / "migrate-sheets-to-github.py"),
                "--project", "DEMO", "--repo", "acme/demo",
                "--mock-sheets", str(sheets_mock), "--mock-github", str(gh_mock),
                "--gh-bin", str(fake_gh),
            ]

            # dry-run performs zero gh writes
            p_dry = subprocess.run(base_args + ["--dry-run"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
            dry = json.loads(p_dry.stdout)
            self.assertEqual(dry["mode"], "dry-run")
            self.assertEqual([x["legacyId"] for x in dry["toCreate"]], ["DEMO-02"])
            self.assertEqual([x["legacyId"] for x in dry["skippedExisting"]], ["DEMO-01"])
            self.assertEqual(dry["skippedDone"], ["DEMO-03"])
            self.assertFalse(gh_log.exists())

            # apply creates labels + DEMO-02 only
            p_app = subprocess.run(base_args + ["--apply"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(p_app.returncode, 0, p_app.stderr)
            app = json.loads(p_app.stdout)
            self.assertEqual(app["mode"], "apply")
            self.assertTrue(app["labelsInitialized"])
            self.assertEqual([x["legacyId"] for x in app["created"]], ["DEMO-02"])
            self.assertFalse(app["created"][0]["closed"])
            calls = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(sum(1 for c in calls if c[:2] == ["label", "create"]), 9)
            create_calls = [c for c in calls if c[:2] == ["issue", "create"]]
            self.assertEqual(len(create_calls), 1)
            body_text = create_calls[0][create_calls[0].index("--body") + 1]
            self.assertIn("Legacy-ID: DEMO-02", body_text)
            self.assertIn("Due: 2027-01-15", body_text)

            # --include-done --apply creates and closes DEMO-03
            gh_log.unlink()
            p_done = subprocess.run(base_args + ["--include-done", "--apply"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(p_done.returncode, 0, p_done.stderr)
            done_res = json.loads(p_done.stdout)
            self.assertEqual([x["legacyId"] for x in done_res["created"]], ["DEMO-02", "DEMO-03"])
            self.assertTrue(next(x for x in done_res["created"] if x["legacyId"] == "DEMO-03")["closed"])
            done_calls = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(sum(1 for c in done_calls if c[:2] == ["issue", "close"]), 1)

            # Re-run with DEMO-02 and DEMO-03 now present -> 0 created (idempotent)
            gh_mock2 = root / "gh_after.json"
            gh_mock2.write_text(json.dumps([
                {"number": 1, "title": "Already migrated task", "state": "OPEN", "labels": [], "body": "Legacy-ID: DEMO-01"},
                {"number": 20, "title": "Open task to migrate", "state": "OPEN", "labels": [], "body": "Legacy-ID: DEMO-02"},
                {"number": 21, "title": "Completed task", "state": "CLOSED", "labels": [], "body": "Legacy-ID: DEMO-03"},
            ]), encoding="utf-8")
            gh_log.unlink()
            p_idem = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "migrate-sheets-to-github.py"),
                 "--project", "DEMO", "--repo", "acme/demo",
                 "--mock-sheets", str(sheets_mock), "--mock-github", str(gh_mock2),
                 "--gh-bin", str(fake_gh), "--include-done", "--apply"],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(p_idem.returncode, 0, p_idem.stderr)
            idem = json.loads(p_idem.stdout)
            self.assertEqual(idem["created"], [])
            self.assertEqual(len(idem["skippedExisting"]), 3)

    def test_sp_verify_warns_on_multiline_gate_without_inline_command(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "- **Gate-Full:**\n"
                "  - `bash scripts/lint-local.sh`\n",
                encoding="utf-8",
            )
            bad = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(bad.returncode, 0, bad.stdout + bad.stderr)
            self.assertIn("Gate-Full has no inline backticked command", bad.stdout)

            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "- **Gate-Full:** `bash scripts/lint-local.sh`\n",
                encoding="utf-8",
            )
            good = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertNotIn("has no inline backticked command", good.stdout)

    def test_human_briefing_reference_rules_and_skills(self) -> None:
        briefing_path = PLUGIN_ROOT / "references" / "briefing.md"
        self.assertTrue(briefing_path.is_file(), "references/briefing.md missing")
        raw = briefing_path.read_bytes()
        self.assertLessEqual(len(raw), 1800, f"references/briefing.md too big: {len(raw)} B")
        txt = raw.decode("utf-8")
        self.assertTrue(all(ord(ch) < 128 for ch in txt), "references/briefing.md must be ASCII-only")
        for token in ("Explain-Mode", "full", "brief", "off", "What", "Why", "Approach", "Nuances"):
            self.assertIn(token, txt, f"Missing {token!r} in references/briefing.md")

        rules_txt = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(rules_txt.encode("utf-8")), 1800)
        self.assertIn("references/briefing.md", rules_txt)
        self.assertIn("Explain-Mode", rules_txt)

        for skill in ("sp-plan", "sp-blueprint", "sp-build", "sp-debug", "sp-sync", "sp-ship"):
            stxt = (PLUGIN_ROOT / "skills" / skill / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("references/briefing.md", stxt, f"{skill} missing references/briefing.md")

        worker_txt = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("briefing", worker_txt)

    def test_runner_stage_briefings_retry_merge_and_summary_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plan = (
                "# Plan\n\n"
                "## Stage-1 [ ] First\nTarget files:\n- src/a.ts\n\n"
                "## Stage-2 [ ] Second\nTarget files:\n- src/b.ts\n"
            )
            repo = _init_feature_repo(td, plan=plan)
            calls: list[str] = []
            gate_calls = {"n": 0}

            def fake_gate(_repo, _plugin, _cmds, timeout_sec=120):
                gate_calls["n"] += 1
                if gate_calls["n"] == 1:
                    return {
                        "passed": False,
                        "failedCmd": "npm test",
                        "failedSegment": "npm test",
                        "results": [{"cmd": "npm test", "exitCode": 1, "passed": False, "elapsedSec": 0.1}],
                        "errorTail": "assertion failed",
                    }
                return {
                    "passed": True,
                    "failedCmd": None,
                    "failedSegment": "",
                    "results": [{"cmd": "npm test", "exitCode": 0, "passed": True, "elapsedSec": 0.1}],
                    "errorTail": "",
                }

            async def fake_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                calls.append(role)
                if role == "Wave Stage-1":
                    self.assertIn("briefing", prompt)
                    return {
                        "status": "done",
                        "summary": "added guard",
                        "blocker": "",
                        "changed_files": ["src/a.ts"],
                        "briefing": {
                            "what": "Added input guard before saving.",
                            "why": "Empty values caused silent corruption.",
                            "approach": "Validated at boundary instead of callers.",
                            "nuances": "Legacy rows remain untouched.",
                        },
                    }
                if role == "Fix Stage-1":
                    return {
                        "status": "done",
                        "summary": "handled null input",
                        "blocker": "",
                        "changed_files": ["src/a_fix.ts"],
                    }
                if role == "Wave Stage-2":
                    return {
                        "status": "done",
                        "summary": "wired helper into caller",
                        "blocker": "",
                        "changed_files": ["src/b.ts"],
                    }
                return "audit ok"

            with unittest.mock.patch.object(waves, "run_deterministic_gate", side_effect=fake_gate):
                report, logs = _run_runner(
                    {"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True},
                    fake_agent,
                )

            self.assertEqual(report["completed"], ["Stage-1", "Stage-2"])
            briefings = report.get("stageBriefings")
            self.assertIsInstance(briefings, list)
            self.assertEqual(len(briefings), 2)

            b1 = briefings[0]
            self.assertEqual(b1["stage"], "Stage-1")
            self.assertEqual(b1["what"], "Added input guard before saving.")
            self.assertEqual(b1["why"], "Empty values caused silent corruption.")
            self.assertEqual(b1["approach"], "Validated at boundary instead of callers.")
            self.assertIn("Legacy rows remain untouched.", b1["nuances"])
            self.assertIn("Retry fix: handled null input", b1["nuances"])
            self.assertIn("src/a_fix.ts", b1["changedFiles"])

            b2 = briefings[1]
            self.assertEqual(b2["stage"], "Stage-2")
            self.assertEqual(b2["what"], "wired helper into caller")
            self.assertEqual(b2["why"], "")
            self.assertEqual(b2["approach"], "")

            self.assertTrue(any(ln.startswith("BRIEFING Stage-1: Added input guard before saving.") for ln in logs))
            self.assertTrue(any(ln.startswith("BRIEFING Stage-2: wired helper into caller") for ln in logs))

    def test_smart_next_footer_in_briefing_rules_and_all_skills(self) -> None:
        briefing_raw = (PLUGIN_ROOT / "references" / "briefing.md").read_bytes()
        self.assertLessEqual(len(briefing_raw), 1800)
        briefing_txt = briefing_raw.decode("utf-8")
        self.assertIn("Also useful now:", briefing_txt)
        for token in ("NEW CHAT", "CONTINUE", "persisted", "GitHub Issue", "handed off", "anchor", "chat-only"):
            self.assertIn(token, briefing_txt, f"Missing {token!r} in references/briefing.md")

        rules_raw = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_bytes()
        self.assertLessEqual(len(rules_raw), 1800)
        rules_txt = rules_raw.decode("utf-8")
        self.assertIn("Also useful now:", rules_txt)
        for token in ("NEW CHAT", "CONTINUE", "persisted", "handed off", "anchor"):
            self.assertIn(token, rules_txt, f"Missing {token!r} in rules/AGENTS.md")

        # [UNIT] Stage-2/3 budget ceilings and Next: persistence contract checks across all 9 skills
        skills = ("sp-discover", "sp-blueprint", "sp-plan", "sp-build", "sp-debug", "sp-sync", "sp-ship", "sp-tasks", "sp-update")
        skill_texts: dict[str, str] = {}
        for skill in skills:
            raw = (PLUGIN_ROOT / "skills" / skill / "SKILL.md").read_bytes()
            self.assertLessEqual(len(raw), 24000, f"{skill} exceeds 24000 B ceiling")
            txt = raw.decode("utf-8")
            self.assertLessEqual(len(txt.splitlines()), 500, f"{skill} exceeds 500 L ceiling")
            self.assertIn("Also useful now:", txt, f"{skill} missing 'Also useful now:'")
            skill_texts[skill] = txt

        disc_tail = skill_texts["sp-discover"].splitlines()[-1]
        self.assertIn("STATUS: ZERO AMBIGUITY LOCKED", disc_tail)
        self.assertIn("Next: Chat: CONTINUE", disc_tail)
        self.assertNotIn("End with `Next: Chat: NEW CHAT`", disc_tail)
        for token in (">= 120K", "scripts/sp-handoff.py", "GitHub Issue `#<N>`", "Chat: NEW CHAT", "anchor", "/sp-blueprint", "/sp-plan", "/sp-tasks add"):
            self.assertIn(token, disc_tail, f"sp-discover locked footer missing {token!r}")

        bp_tail = skill_texts["sp-blueprint"].splitlines()[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/SPEC.md", "docs/DECISIONS.md", "anchor", "/sp-plan [scope]"):
            self.assertIn(token, bp_tail, f"sp-blueprint footer missing {token!r}")

        plan_tail = skill_texts["sp-plan"].splitlines()[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/PLAN.md", "anchor", "/sp-build all", "/sp-build Stage-1"):
            self.assertIn(token, plan_tail, f"sp-plan footer missing {token!r}")

        build_lines = skill_texts["sp-build"].splitlines()
        post_runner_line = next(ln for ln in build_lines if "Post-Runner Handoff" in ln)
        wave_end_line = next(ln for ln in build_lines if "End-of-Wave Verify" in ln)
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/PLAN.md", "runner report", "anchor", "/sp-debug", "/sp-build <halted-stage>", "/sp-ship"):
            self.assertIn(token, post_runner_line, f"sp-build post-runner footer missing {token!r}")
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/PLAN.md", "GitHub Issue `#<N>`", "anchor", "/sp-build Stage-(N+1)", "/sp-ship", "/sp-plan #<N>"):
            self.assertIn(token, wave_end_line, f"sp-build wave-end footer missing {token!r}")

        tasks_tail = skill_texts["sp-tasks"].splitlines()[-1]
        for token in ("Chat: CONTINUE", "unpersisted", "prepare-add", "apply", "Chat: NEW CHAT", "persisted", "/sp-plan #<N>"):
            self.assertIn(token, tasks_tail, f"sp-tasks footer missing {token!r}")

        # [UNIT] Stage-3 Next: persistence contract checks for debug, sync, ship, and update skills
        debug_lines = skill_texts["sp-debug"].splitlines()
        debug_retry_line = next(ln for ln in debug_lines if "Retry Stop-Loss" in ln)
        for token in (">= 120K", "scripts/sp-handoff.py", "Chat: NEW CHAT", "Chat: CONTINUE", "anchor"):
            self.assertIn(token, debug_retry_line, f"sp-debug retry stop-loss missing {token!r}")
        debug_pre_apply_line = next(ln for ln in debug_lines if "Resolve contract forks" in ln)
        for token in ("Next: Chat: CONTINUE", "Run: apply", "unpersisted"):
            self.assertIn(token, debug_pre_apply_line, f"sp-debug Phase 1 pre-apply missing {token!r}")
        debug_tail = debug_lines[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "Run: /sp-ship", "anchor"):
            self.assertIn(token, debug_tail, f"sp-debug Phase 2 footer missing {token!r}")

        sync_lines = skill_texts["sp-sync"].splitlines()
        sync_findings_line = next(ln for ln in sync_lines if "Re-verify `P0/P1`" in ln)
        for token in ("<= 5", "Next: Chat: CONTINUE", "Run: apply", "unpersisted", "docs/PLAN.md", "Next: Chat: NEW CHAT", "Run: /sp-build all", "anchor"):
            self.assertIn(token, sync_findings_line, f"sp-sync findings line missing {token!r}")
        sync_tail = sync_lines[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "Run: /sp-ship", "anchor"):
            self.assertIn(token, sync_tail, f"sp-sync post-apply footer missing {token!r}")

        ship_tail = skill_texts["sp-ship"].splitlines()[-1]
        for token in (
            "Next: Chat: CONTINUE",
            "Run: apply",
            "Next: Chat: NEW CHAT",
            "/sp-plan #<N>",
            "When `BLOCKED`",
            "/sp-tasks add",
            "scripts/sp-handoff.py",
            "anchor",
            "never mix implementation fixes into the `/sp-ship` chat",
        ):
            self.assertIn(token, ship_tail, f"sp-ship footer missing {token!r}")

        update_tail = skill_texts["sp-update"].splitlines()[-1]
        for token in (
            "Next: Chat: CONTINUE",
            "Run: apply",
            "/sp-tasks add",
            "unpersisted",
            ">= 120K",
            "scripts/sp-handoff.py",
            "Next: Chat: NEW CHAT",
            "persisted",
            "no edits are proposed",
            "anchor",
        ):
            self.assertIn(token, update_tail, f"sp-update footer missing {token!r}")

    def test_session_start_update_reminder(self) -> None:
        from datetime import date, timedelta

        hooks = _load_script("sp_session_hooks_upd", "_sp_session_hooks.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp_dir = root / "plugins" / "spec-pipeline"
            (sp_dir / "config").mkdir(parents=True)
            ws = root / "ws"
            ws.mkdir()

            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 14}}
            # Missing last-update.json -> no user_markdown reminder
            out_miss = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            self.assertNotIn("metadata", out_miss["injectSteps"][0]["systemMessage"])
            self.assertIn(f"repo={ws.name}", out_miss["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Fresh check (5 days ago) -> no user_markdown reminder
            fresh = (date.today() - timedelta(days=5)).isoformat()
            (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": fresh}), encoding="utf-8")
            out_fresh = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            self.assertNotIn("metadata", out_fresh["injectSteps"][0]["systemMessage"])

            # Stale check (20 days ago) -> user_markdown reminder + skeleton
            stale = (date.today() - timedelta(days=20)).isoformat()
            (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale}), encoding="utf-8")
            out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            sm = out["injectSteps"][0]["systemMessage"]
            self.assertIn(f"repo={ws.name}", sm["systemMessage"])
            self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
            self.assertIn("/sp-update", sm["metadata"]["user_markdown"])
            self.assertIn("20d ago", sm["metadata"]["user_markdown"])

            # Disabled via updateReminderDays: 0 -> no user_markdown reminder
            disabled_policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0}}
            out_dis = hooks.handle_session_start({"workspacePaths": [str(ws)]}, disabled_policy, sp_dir, False)
            self.assertNotIn("metadata", out_dis["injectSteps"][0]["systemMessage"])

    def test_session_start_update_reminder_prefers_plugin_data(self) -> None:
        from datetime import date, timedelta

        hooks = _load_script("sp_session_hooks_upd_pd", "_sp_session_hooks.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp_dir = root / "plugins" / "spec-pipeline"
            (sp_dir / "config").mkdir(parents=True)
            dd = root / "sp-data"
            dd.mkdir(parents=True)
            ws = root / "ws"
            ws.mkdir()

            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 14}}
            fresh = (date.today() - timedelta(days=3)).isoformat()
            stale_18 = (date.today() - timedelta(days=18)).isoformat()
            stale_25 = (date.today() - timedelta(days=25)).isoformat()

            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                # Newer sp-data fresh date beats older bundled stale date -> no reminder
                (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_25}), encoding="utf-8")
                (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": fresh}), encoding="utf-8")
                out1 = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
                self.assertNotIn("metadata", out1["injectSteps"][0]["systemMessage"])

                # Newer bundled fresh date beats older sp-data stale date -> no reminder
                (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": fresh}), encoding="utf-8")
                (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_25}), encoding="utf-8")
                out2 = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
                self.assertNotIn("metadata", out2["injectSteps"][0]["systemMessage"])

                # Both stale: newer sp-data date (18d ago) wins over older bundled date (25d ago)
                (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_25}), encoding="utf-8")
                (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_18}), encoding="utf-8")
                out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
                md = out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
                self.assertIn("18d ago", md)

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

    def _make_skill_plugin(self, plugins_dir: Path, name: str, skill_count: int, disabled: bool = False) -> Path:
        pdir = plugins_dir / name
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "plugin.json").write_text(json.dumps({"name": name, "disabled": disabled}), encoding="utf-8")
        for i in range(skill_count):
            sd = pdir / "skills" / f"skill-{i:02d}"
            sd.mkdir(parents=True, exist_ok=True)
            (sd / "SKILL.md").write_text(f"---\nname: skill-{i:02d}\ndescription: Demo\n---\n", encoding="utf-8")
        return pdir

    def test_session_start_skeleton_budget_fields_and_subagent_skip(self) -> None:
        hooks = _load_script("sp_session_hooks_skel", "_sp_session_hooks.py")
        self.assertEqual(hooks.DEFAULT_SESSION_LIMITS["heavyPluginSkillThreshold"], 8)
        limits = dict(hooks.DEFAULT_SESSION_LIMITS)
        hooks.merge_session_policy_limits({"heavyPluginSkillThreshold": 12}, limits)
        self.assertEqual(limits["heavyPluginSkillThreshold"], 12)
        for bad_val in (0, -3, False, True, "10"):
            hooks.merge_session_policy_limits({"heavyPluginSkillThreshold": bad_val}, limits)
            self.assertEqual(limits["heavyPluginSkillThreshold"], 12)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            sp_dir = self._make_skill_plugin(plugins_dir, "spec-pipeline", 9)
            self._make_skill_plugin(plugins_dir, "mega-kit", 10)
            self._make_skill_plugin(plugins_dir, "small-kit", 7)
            self._make_skill_plugin(plugins_dir, "off-kit", 12, disabled=True)

            ws = root / "demo-app"
            ws.mkdir()
            subprocess.run(["git", "init", "-b", "feature-x", str(ws)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ws), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(ws), "config", "user.name", "Test"], check=True)
            (ws / "docs").mkdir()
            (ws / "docs" / "PLAN.md").write_text(
                "## Stage-1 [x] Done\n- `a.py`\n## Stage-2 [ ] Next\n- `b.py`\n## Stage-3 [ ] Last\n- `c.py`\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(ws), "commit", "-m", "init"], check=True, capture_output=True)
            (ws / "dirty.txt").write_text("changed\n", encoding="utf-8")

            policy = {"limits": {**hooks.DEFAULT_SESSION_LIMITS, "enableMcpCheck": False, "updateReminderDays": 0}}
            out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            self.assertEqual(len(out["injectSteps"]), 1)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg.encode("utf-8")), 600)
            self.assertIn("repo=demo-app", msg)
            self.assertIn("branch=feature-x", msg)
            self.assertIn("dirty=1", msg)
            self.assertIn("pending=2", msg)
            self.assertIn("mega-kit", msg)
            self.assertIn(".agents/plugins.json", msg)
            self.assertNotIn("spec-pipeline", msg)
            self.assertNotIn("small-kit", msg)
            self.assertNotIn("off-kit", msg)

            # Subagent/worker emits {}
            self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, True), {})

            # F-10: root PLAN.md fallback when docs/PLAN.md is absent
            root_plan_ws = root / "root-plan-app"
            root_plan_ws.mkdir()
            (root_plan_ws / "PLAN.md").write_text("## Stage-1 [ ] Solo\n- `x.py`\n", encoding="utf-8")
            rp_out = hooks.handle_session_start({"workspacePaths": [str(root_plan_ws)]}, policy, sp_dir, False)
            self.assertIn("pending=1", rp_out["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Truncation guard keeps skeleton strictly <= 600 B even with dozens of heavy plugins
            for idx in range(30):
                self._make_skill_plugin(plugins_dir, f"very-long-global-plugin-name-{idx:02d}", 10)
            big_out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            big_msg = big_out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(big_msg.encode("utf-8")), 600)
            self.assertIn(".agents/plugins.json", big_msg)

        loc = len((PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(loc, 785)

    def test_heavy_unused_plugins_audit_and_preflight(self) -> None:
        audit = _load_script("sp_harness_audit_hp", "_sp_harness_audit.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            sp_dir = self._make_skill_plugin(plugins_dir, "spec-pipeline", 9)
            (sp_dir / "rules").mkdir()
            (sp_dir / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            self._make_skill_plugin(plugins_dir, "cloudflare", 10)
            self._make_skill_plugin(plugins_dir, "small-kit", 7)
            self._make_skill_plugin(plugins_dir, "disabled-heavy", 12, disabled=True)

            ws = root / "repo"
            ws.mkdir()
            (ws / "AGENTS.md").write_text("# Agents\nGate-Fast: `true`\nGate-Full: `true`\n", encoding="utf-8")

            # Unused 10-skill cloudflare triggers WARN in audit and preflight
            found = audit.detect_unused_heavy_plugins(ws, sp_dir, threshold=8)
            self.assertEqual([h["plugin"] for h in found], ["cloudflare"])
            res_warn = audit.run_harness_audit(sp_dir, config_dir=root / "no-cfg", workspace_root=ws)
            by_id = {c["id"]: c for c in res_warn["checks"]}
            self.assertEqual(by_id["heavy-unused-plugins"]["status"], "WARN")
            self.assertIn("cloudflare", by_id["heavy-unused-plugins"]["detail"])
            self.assertIn(".agents/plugins.json", by_id["heavy-unused-plugins"]["detail"])

            pf_warn = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--strict"])
            self.assertEqual(pf_warn.returncode, 1, pf_warn.stdout + pf_warn.stderr)
            self.assertIn("sp-preflight: WARN", pf_warn.stdout)
            self.assertIn("cloudflare", pf_warn.stdout)
            self.assertIn(".agents/plugins.json", pf_warn.stdout)

            pf_json = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--json"])
            report = json.loads(pf_json.stdout)
            self.assertEqual([h["plugin"] for h in report["heavyPlugins"]], ["cloudflare"])

            # Marker file wrangler.toml clears the warning
            (ws / "wrangler.toml").write_text("name = 'demo'\n", encoding="utf-8")
            self.assertEqual(audit.detect_unused_heavy_plugins(ws, sp_dir, threshold=8), [])
            res_marker = audit.run_harness_audit(sp_dir, config_dir=root / "no-cfg", workspace_root=ws)
            self.assertEqual({c["id"]: c for c in res_marker["checks"]}["heavy-unused-plugins"]["status"], "PASS")
            pf_ok = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--strict"])
            self.assertEqual(pf_ok.returncode, 0, pf_ok.stdout + pf_ok.stderr)
            self.assertIn("sp-preflight: READY", pf_ok.stdout)

            # Removing marker and excluding via .agents/plugins.json also clears the warning
            (ws / "wrangler.toml").unlink()
            (ws / ".agents").mkdir()
            (ws / ".agents" / "plugins.json").write_text(json.dumps({"exclude": ["cloudflare"]}), encoding="utf-8")
            self.assertEqual(audit.detect_unused_heavy_plugins(ws, sp_dir, threshold=8), [])
            pf_exc = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--strict"])
            self.assertEqual(pf_exc.returncode, 0, pf_exc.stdout + pf_exc.stderr)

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

    def test_session_start_unseen_radar_badge_and_helper_extraction(self) -> None:
        radar = _load_script("sp_radar_badge", "_sp_radar.py")
        hooks = _load_script("sp_session_hooks_badge", "_sp_session_hooks.py")
        self.assertTrue(callable(getattr(radar, "build_update_reminder", None)))
        self.assertTrue(callable(getattr(radar, "build_unseen_radar_badge", None)))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugins" / "spec-pipeline"
            (pr / "config").mkdir(parents=True)
            bundled_path = pr / "config" / "last-update.json"
            bundled_raw = json.dumps({"lastCheckedDate": "2026-12-20", "seenUrls": []})
            bundled_path.write_text(bundled_raw, encoding="utf-8")
            dd = root / "sp-data"
            dd.mkdir()
            ws = root / "ws"
            ws.mkdir()

            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0}}
            before_files = sorted(str(p.relative_to(pr)) for p in pr.rglob("*"))

            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                # Missing radar-latest.md -> silent
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")
                out_none = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_none["injectSteps"][0]["systemMessage"])

                radar_md = "\n".join([
                    "## Antigravity & AI-Dev Radar",
                    "- Last checked: `2026-12-20`",
                    "- Releases JSON: https://example.test/releases.json",
                    "",
                    "#### Feed A (2 new)",
                    "- [2026-12-26] [Release One](https://example.test/r1) - first item",
                    "- [2026-12-27] [Release Two](https://example.test/r2) - second item",
                    "- [2026-12-26] [Release One Dup](https://example.test/r1) - duplicate url",
                    "",
                    "#### Broken Feed [ERROR]",
                    "- URLError: failed fetching https://example.test/err - [Err Link](https://example.test/err-link)",
                    "",
                    "### Search-Only Sources",
                    "- `s1` (Src): https://example.test/search | query: `test`",
                    "- [Search Item](https://example.test/search-item)",
                    "",
                ])
                (dd / "radar-latest.md").write_text(radar_md, encoding="utf-8")

                # Unseen items -> main SessionStart emits zero-token user_markdown badge
                out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                sm = out["injectSteps"][0]["systemMessage"]
                self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
                self.assertNotIn("radar-latest.md", sm["systemMessage"])
                md = sm["metadata"]["user_markdown"]
                self.assertIn("2 unseen items", md)
                self.assertIn("radar-latest.md", md)
                self.assertIn("/sp-update", md)

                # Subagent/worker emits {}
                self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, True), {})

                # Partially seen via seenUrls -> singular noun
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-20", "seenUrls": ["https://example.test/r1"]}),
                    encoding="utf-8",
                )
                badge_one = radar.build_unseen_radar_badge(pr)
                self.assertIn("1 unseen item", badge_one)
                self.assertNotIn("items", badge_one)

                # All seen via seenUrls -> silent
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-20", "seenUrls": ["https://example.test/r1", "https://example.test/r2"]}),
                    encoding="utf-8",
                )
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")
                out_seen = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_seen["injectSteps"][0]["systemMessage"])

                # All seen via newer lastCheckedDate -> silent
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-28", "seenUrls": []}),
                    encoding="utf-8",
                )
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")
                out_newer = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_newer["injectSteps"][0]["systemMessage"])

                # Undated item shows until added to seenUrls
                (dd / "radar-latest.md").write_text(
                    "#### Feed U (1 new)\n- [Undated Note](https://example.test/u1) - info\n",
                    encoding="utf-8",
                )
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-28", "seenUrls": []}),
                    encoding="utf-8",
                )
                self.assertIn("1 unseen item", radar.build_unseen_radar_badge(pr))
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-28", "seenUrls": ["https://example.test/u1"]}),
                    encoding="utf-8",
                )
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")

            # SEC-001: plugin root never mutated
            after_files = sorted(str(p.relative_to(pr)) for p in pr.rglob("*"))
            self.assertEqual(before_files, after_files)
            self.assertEqual(bundled_path.read_text(encoding="utf-8"), bundled_raw)

        hooks_loc = len((PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(hooks_loc, 770)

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


class TestSpHandoff(unittest.TestCase):
    def test_sp_handoff_create_archive_dry_run_and_security(self) -> None:
        import errno
        import http.client
        import socket
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        calls: list[dict[str, object]] = []
        state = {"archive_status": 200, "create_status": 200, "echo_token": False}
        secret_token = "-".join(("mock", "csrf", "probe"))

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw) if raw else {}
                calls.append({
                    "path": self.path,
                    "content_type": self.headers.get("Content-Type"),
                    "connect": self.headers.get("Connect-Protocol-Version"),
                    "csrf": self.headers.get("x-antigravity-csrf-token"),
                    "body": body,
                })
                if self.path == "/product.v1.ConversationService/CreateConversation":
                    if state["create_status"] != 200:
                        msg = f"forbidden token={secret_token}" if state["echo_token"] else "forbidden"
                        self.send_response(state["create_status"])
                        self.end_headers()
                        self.wfile.write(msg.encode("utf-8"))
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"conversationId": "conv-new-123"}).encode("utf-8"))
                    return
                if self.path == "/product.v1.ConversationService/UpdateConversation":
                    if state["archive_status"] != 200:
                        self.send_response(state["archive_status"])
                        self.end_headers()
                        self.wfile.write(b"archive failed")
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            addr = f"127.0.0.1:{srv.server_address[1]}"
            loopback_blocked = False
            try:
                with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=1):
                    pass
            except OSError as exc:
                if exc.errno in (errno.EPERM, errno.EACCES):
                    loopback_blocked = True

            handoff_mod = _load_script("sp_handoff_int", "sp-handoff.py")

            def _invoke_http(args: list[str], env_map: dict[str, str]) -> subprocess.CompletedProcess[str]:
                if not loopback_blocked:
                    return run_script("sp-handoff.py", args, env=env_map)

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
                    rc = handoff_mod.main(args)
                return subprocess.CompletedProcess(["sp-handoff.py", *args], rc, out_buf.getvalue(), err_buf.getvalue())

            with tempfile.TemporaryDirectory() as td:
                prompt_file = Path(td) / "prompt.md"
                prompt_file.write_text("Resume Stage-3 from scripts/sp-handoff.py:10", encoding="utf-8")
                base_env = {
                    "ANTIGRAVITY_LS_ADDRESS": addr,
                    "ANTIGRAVITY_CSRF_TOKEN": secret_token,
                    "ANTIGRAVITY_PROJECT_ID": "proj-abc",
                    "ANTIGRAVITY_CONVERSATION_ID": "conv-old-001",
                }

                if loopback_blocked:
                    sb = run_script("sp-handoff.py", ["--title", "SandboxProbe", "--prompt", "hi"], env=base_env)
                    self.assertNotEqual(sb.returncode, 0)
                    self.assertIn("BypassSandbox=true", sb.stderr)
                    self.assertNotIn(secret_token, sb.stdout + sb.stderr)
                    calls.clear()

                # 1. Create + archive success with --prompt-file and --tag dedupe
                p1 = _invoke_http(
                    ["--title", "Next Wave", "--prompt-file", str(prompt_file), "--tag", "build", "--tag", "handoff", "--tag", "build", "--archive-source"],
                    base_env,
                )
                self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
                self.assertEqual(p1.stdout.strip(), "[Next Wave](conversation://conv-new-123)")
                self.assertNotIn(secret_token, p1.stdout + p1.stderr)
                self.assertEqual(len(calls), 2)
                c_create, c_arch = calls[0], calls[1]
                self.assertEqual(c_create["path"], "/product.v1.ConversationService/CreateConversation")
                self.assertEqual(c_create["content_type"], "application/json")
                self.assertEqual(c_create["connect"], "1")
                self.assertEqual(c_create["csrf"], secret_token)
                self.assertEqual(
                    c_create["body"],
                    {
                        "title": "Next Wave",
                        "model": "gemini-4-neon-high",
                        "tags": ["build", "handoff"],
                        "prompt": [{"text": "Resume Stage-3 from scripts/sp-handoff.py:10"}],
                        "projectId": "proj-abc",
                    },
                )
                self.assertEqual(c_arch["path"], "/product.v1.ConversationService/UpdateConversation")
                self.assertEqual(c_arch["body"], {"conversationId": "conv-old-001", "annotations": {"archived": True}})

                # 2. Archive partial failure -> exit 0 with clickable link + warning
                calls.clear()
                state["archive_status"] = 500
                p2 = _invoke_http(
                    ["--title", "Keep Link", "--prompt", "hi", "--archive-source"],
                    base_env,
                )
                self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
                self.assertEqual(p2.stdout.strip(), "[Keep Link](conversation://conv-new-123)")
                self.assertTrue(p2.stderr.strip())
                self.assertNotIn(secret_token, p2.stdout + p2.stderr)

                # 3. Dry-run never hits server and never leaks token
                calls.clear()
                p3 = run_script(
                    "sp-handoff.py",
                    ["--title", "Dry", "--prompt", "check", "--dry-run", "--json"],
                    env=base_env,
                )
                self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
                self.assertEqual(len(calls), 0)
                self.assertNotIn(secret_token, p3.stdout + p3.stderr)
                dry_obj = json.loads(p3.stdout)
                self.assertTrue(dry_obj.get("dryRun"))
                self.assertEqual(dry_obj["body"]["model"], "gemini-4-neon-high")

                # 4. HTTP 403 -> non-zero, scrubbed token, BypassSandbox=true hint
                state["create_status"] = 403
                state["echo_token"] = True
                p4 = _invoke_http(
                    ["--title", "Blocked", "--prompt", "go"],
                    base_env,
                )
                self.assertNotEqual(p4.returncode, 0)
                self.assertIn("BypassSandbox=true", p4.stderr)
                self.assertNotIn(secret_token, p4.stdout + p4.stderr)

                # 5. Non-loopback ls_address rejection
                calls.clear()
                for bad_addr in ("192.168.1.5:8080", "http://127.0.0.1:8080", "localhost:8080/x", "localhost:70000", "localhost:8080 bad"):
                    p5 = run_script(
                        "sp-handoff.py",
                        ["--title", "Bad", "--prompt", "go", "--ls-address", bad_addr],
                        env=base_env,
                    )
                    self.assertNotEqual(p5.returncode, 0, f"Accepted invalid address: {bad_addr}")
                self.assertEqual(len(calls), 0)

                # 6. Missing env error
                clean_env = {k: v for k, v in os.environ.items() if not k.startswith("ANTIGRAVITY_")}
                p6 = subprocess.run(
                    [sys.executable, "-B", str(SCRIPTS_DIR / "sp-handoff.py"), "--title", "NoEnv", "--prompt", "go"],
                    capture_output=True, text=True, timeout=15, env=clean_env, check=False,
                )
                self.assertNotEqual(p6.returncode, 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sp_handoff_strict_model_config_and_narrowed_http_error_catch(self) -> None:
        import urllib.error

        handoff_src = (SCRIPTS_DIR / "sp-handoff.py").read_text(encoding="utf-8")
        self.assertNotIn("except Exception:", handoff_src)
        self.assertIn("except (OSError, ValueError):", handoff_src)

        handoff_mod = _load_script("sp_handoff_strict_t", "sp-handoff.py")
        secret_tok = "tok-super-secret-42"

        class _BrokenReader:
            def read(self) -> bytes:
                raise OSError(f"read failed {secret_tok}")

            def close(self) -> None:
                return

        class _FakeOpener:
            def open(self, *_a, **_kw):
                raise urllib.error.HTTPError("http://127.0.0.1:9/x", 500, "err", None, _BrokenReader())  # type: ignore[arg-type]

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(handoff_mod.HandoffError) as ctx:
                handoff_mod.post_connect_json(f"http://127.0.0.1:9/{secret_tok}", secret_tok, {})
        self.assertIn("HTTP 500", str(ctx.exception))
        self.assertNotIn(secret_tok, str(ctx.exception))

        # 400-char HTTPError body preserves full text without 200-char truncation while scrubbing CSRF token
        long_prefix = "A" * 180
        long_tail = "Z" * 190
        long_body = f"{long_prefix} tok={secret_tok} {long_tail} tail={secret_tok}"
        self.assertGreater(len(long_body), 400)

        class _LongBodyReader:
            def read(self) -> bytes:
                return long_body.encode("utf-8")

            def close(self) -> None:
                return

        class _LongBodyOpener:
            def open(self, *_a, **_kw):
                raise urllib.error.HTTPError("http://127.0.0.1:9/x", 400, "bad", None, _LongBodyReader())  # type: ignore[arg-type]

        with mock.patch("urllib.request.build_opener", return_value=_LongBodyOpener()):
            with self.assertRaises(handoff_mod.HandoffError) as long_ctx:
                handoff_mod.post_connect_json("http://127.0.0.1:9/x", secret_tok, {})
        long_err = str(long_ctx.exception)
        self.assertIn(long_prefix, long_err)
        self.assertIn(long_tail, long_err)
        self.assertIn("tok=[REDACTED]", long_err)
        self.assertIn("tail=[REDACTED]", long_err)
        self.assertNotIn(secret_tok, long_err)

        # Strict limits.models & limits.modelRegistry fail-fast without silent pro/flash fallback
        with tempfile.TemporaryDirectory() as td:
            for label, override in (
                ("empty", {"limits": {"models": {"handoff": "  "}}}),
                ("legacy_pro", {"limits": {"models": {"handoff": "pro"}}}),
                ("unknown", {"limits": {"models": {"handoff": "nope-model"}}}),
                ("non_dict", {"limits": {"models": ["bad"]}}),
                ("empty_names", {"limits": {"modelRegistry": {"validDisplayNames": []}}}),
                ("empty_map", {"limits": {"modelRegistry": {"handoffSlugMap": {}}}}),
                ("unmapped", {"limits": {"models": {"handoff": "Unmapped Display"}, "modelRegistry": {"validDisplayNames": ["Unmapped Display"], "handoffSlugMap": {"Other": "other-slug"}}}}),
            ):
                dd = Path(td) / label
                dd.mkdir()
                (dd / "guard-policy.json").write_text(json.dumps(override), encoding="utf-8")
                err_buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}, clear=False),
                    contextlib.redirect_stderr(err_buf),
                ):
                    rc = handoff_mod.main(["--title", "T", "--prompt", "hi", "--dry-run"])
                self.assertEqual(rc, 1, label)
                self.assertIn("limits.model", err_buf.getvalue(), label)

            # Missing limits.modelRegistry in plugin_root fails fast
            bare_root = Path(td) / "bare_root"
            (bare_root / "config").mkdir(parents=True)
            (bare_root / "config" / "guard-policy.json").write_text(
                json.dumps({"limits": {"models": {"handoff": "Orchestrator (Neon)"}}}),
                encoding="utf-8",
            )
            with self.assertRaises(handoff_mod.HandoffError) as miss_ctx:
                handoff_mod.resolve_handoff_model(bare_root)
            self.assertIn("limits.modelRegistry", str(miss_ctx.exception))

            # Explicit override in $PLUGIN_DATA handoffSlugMap emits mapped custom slug
            custom_dd = Path(td) / "custom_slug"
            custom_dd.mkdir()
            (custom_dd / "guard-policy.json").write_text(
                json.dumps({"limits": {"modelRegistry": {"handoffSlugMap": {"Orchestrator (Neon)": "neon-orch-v2"}}}}),
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(custom_dd)}, clear=False),
                contextlib.redirect_stdout(out_buf),
            ):
                rc_custom = handoff_mod.main(["--title", "T", "--prompt", "hi", "--dry-run", "--json"])
            self.assertEqual(rc_custom, 0)
            self.assertEqual(json.loads(out_buf.getvalue())["body"]["model"], "neon-orch-v2")

            # Explicit invalid --model fails fast
            err_buf2 = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT)}, clear=False),
                contextlib.redirect_stderr(err_buf2),
            ):
                rc2 = handoff_mod.main(["--title", "T", "--prompt", "hi", "--model", "pro", "--dry-run"])
            self.assertEqual(rc2, 1)
            self.assertIn("limits.models", err_buf2.getvalue())


class TestSpTrimAndPreToolOverwrite(unittest.TestCase):
    def test_sp_trim_cli_bounds_exit_code_log_and_traversal_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_dir = root / "scratch" / "cmd-logs"
            noisy = root / "noisy.py"
            noisy.write_text(
                "import sys\n"
                "for i in range(1, 301):\n"
                "    print(f'line-{i:03d} ' + 'x' * 40)\n"
                "print('stderr-marker', file=sys.stderr)\n"
                "sys.exit(7)\n",
                encoding="utf-8",
            )
            proc = run_script(
                "sp-trim.py",
                ["--log-dir", str(log_dir), "--max-lines", "80", "--max-bytes", "6144", "--", sys.executable, "-B", str(noisy)],
            )
            self.assertEqual(proc.returncode, 7)
            out_lines = proc.stdout.splitlines()
            self.assertLessEqual(len(out_lines), 80)
            self.assertLessEqual(len(proc.stdout.encode("utf-8")), 6144)

            logs = list(log_dir.glob("*.log"))
            self.assertEqual(len(logs), 1)
            log_path = logs[0]
            self.assertIn(str(log_path), proc.stdout)
            saved = log_path.read_text(encoding="utf-8")
            self.assertIn("line-001", saved)
            self.assertIn("line-300", saved)
            self.assertIn("stderr-marker", saved)

            # Traversal in --log-dir must be rejected without creating files or running command.
            marker = root / "should_not_exist.txt"
            bad_log_dir = str(log_dir / ".." / "escaped")
            bad = run_script(
                "sp-trim.py",
                ["--log-dir", bad_log_dir, "--", sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"],
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(marker.exists())
            self.assertFalse((root / "scratch" / "escaped").exists())

            # Crafted command token with .. must still resolve strictly inside resolved --log-dir.
            (root / "sub").mkdir()
            crafted_dir = root / "crafted_logs"
            crafted_cmd = str(root / "sub" / ".." / "noisy.py")
            crafted = run_script(
                "sp-trim.py",
                ["--log-dir", str(crafted_dir), "--", sys.executable, "-B", crafted_cmd],
            )
            self.assertEqual(crafted.returncode, 7)
            crafted_logs = list(crafted_dir.glob("*.log"))
            self.assertEqual(len(crafted_logs), 1)
            self.assertEqual(crafted_logs[0].resolve().parent, crafted_dir.resolve())

    def test_pre_tool_overwrite_rtk_trim_off_skips_and_wait_ms(self) -> None:
        guard = _load_script("sp_guard_v52", "sp-guard.py")
        trim_mod = _load_script("sp_trim_v52", "sp-trim.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art_dir = root / "artifacts"
            fake_bin = root / "bin"
            fake_bin.mkdir(parents=True)
            rtk_stub = fake_bin / "rtk"
            rtk_stub.write_text("#!/bin/sh\necho rtk:$*\n", encoding="utf-8")
            rtk_stub.chmod(0o755)

            base_limits = {
                "enableCliCompression": True,
                "cliCompressionMode": "hybrid",
                "autoSyncWaitMs": 10000,
                "heavyPluginSkillThreshold": 8,
            }

            # 1. hybrid + rtk on PATH
            with mock.patch("shutil.which", side_effect=lambda name: str(rtk_stub) if name == "rtk" else None):
                ow_diff = trim_mod.build_pre_tool_overwrite({"CommandLine": "git diff --stat"}, base_limits, PLUGIN_ROOT, str(art_dir))
                self.assertEqual(ow_diff.get("CommandLine"), "rtk git diff --stat")
                self.assertEqual(ow_diff.get("WaitMsBeforeAsync"), 10000)

                ow_unit = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "python3 -B -m unittest"}, base_limits, PLUGIN_ROOT, str(art_dir)
                )
                self.assertIn("sp-trim.py", ow_unit.get("CommandLine", ""))
                self.assertIn(str(art_dir / "scratch" / "cmd-logs"), ow_unit.get("CommandLine", ""))
                self.assertTrue(ow_unit.get("CommandLine", "").endswith("-- python3 -B -m unittest"))

                # 2. trim mode overrides rtk even when rtk is on PATH
                ow_trim_mode = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "git status"}, {**base_limits, "cliCompressionMode": "trim"}, PLUGIN_ROOT, str(art_dir)
                )
                self.assertIn("sp-trim.py", ow_trim_mode.get("CommandLine", ""))
                self.assertNotIn("rtk ", ow_trim_mode.get("CommandLine", ""))

            # 3. hybrid + no rtk on PATH -> falls back to sp-trim.py
            with mock.patch("shutil.which", return_value=None):
                ow_no_rtk = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "git status"}, base_limits, PLUGIN_ROOT, str(art_dir)
                )
                self.assertIn("sp-trim.py", ow_no_rtk.get("CommandLine", ""))
                self.assertTrue(ow_no_rtk.get("CommandLine", "").endswith("-- git status"))

            # 4. off mode and enableCliCompression=false omit CommandLine
            for disabled_lim in (
                {**base_limits, "cliCompressionMode": "off"},
                {**base_limits, "enableCliCompression": False},
            ):
                ow_off = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "git status"}, disabled_lim, PLUGIN_ROOT, str(art_dir)
                )
                self.assertNotIn("CommandLine", ow_off)
                self.assertEqual(ow_off.get("WaitMsBeforeAsync"), 10000)

            # 5. INV-003 skips: pipes, redirections, subshells, heredocs, substitutions, chains, mutations
            with mock.patch("shutil.which", return_value=str(rtk_stub)):
                for skip_cmd in (
                    "git status | grep foo",
                    "git diff > diff.patch",
                    "cat < input.txt",
                    "(git status)",
                    "cat <<EOF",
                    "echo $(git status)",
                    "echo `git status`",
                    "git status && ls",
                    "git status || ls",
                    "git status; ls",
                    "git commit -m 'msg'",
                    "rm -rf /tmp/nonexistent",
                ):
                    ow_skip = trim_mod.build_pre_tool_overwrite(
                        {"CommandLine": skip_cmd}, base_limits, PLUGIN_ROOT, str(art_dir)
                    )
                    self.assertNotIn("CommandLine", ow_skip, f"INV-003 violated for: {skip_cmd}")

            # 6. WaitMsBeforeAsync rules (BR-005)
            ow_low = trim_mod.build_pre_tool_overwrite(
                {"CommandLine": "echo hi", "WaitMsBeforeAsync": 5000}, base_limits, PLUGIN_ROOT, str(art_dir)
            )
            self.assertEqual(ow_low.get("WaitMsBeforeAsync"), 10000)

            ow_high = trim_mod.build_pre_tool_overwrite(
                {"CommandLine": "echo hi", "WaitMsBeforeAsync": 12000}, base_limits, PLUGIN_ROOT, str(art_dir)
            )
            self.assertNotIn("WaitMsBeforeAsync", ow_high)

            ow_daemon = trim_mod.build_pre_tool_overwrite(
                {"CommandLine": "echo hi", "IsDaemon": True, "WaitMsBeforeAsync": 5000}, base_limits, PLUGIN_ROOT, str(art_dir)
            )
            self.assertNotIn("WaitMsBeforeAsync", ow_daemon)

            # 7. End-to-end sp-guard.py load_policy + PreToolUse subprocess
            dd = root / "data"
            with mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}):
                pol = guard.load_policy()
                self.assertTrue(pol["limits"]["enableCliCompression"])
                self.assertEqual(pol["limits"]["cliCompressionMode"], "hybrid")
                self.assertEqual(pol["limits"]["autoSyncWaitMs"], 10000)
                self.assertEqual(pol["limits"]["heavyPluginSkillThreshold"], 8)

            proc = run_script(
                "sp-guard.py",
                [],
                stdin_data=json.dumps({
                    "hookEventName": "PreToolUse",
                    "conversationId": "trim1",
                    "lastUserInput": "run tests",
                    "artifactDirectoryPath": str(art_dir),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -B -m unittest", "WaitMsBeforeAsync": 5000}},
                }),
                env={"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)},
            )
            self.assertEqual(proc.returncode, 0)
            res = json.loads(proc.stdout)
            self.assertEqual(res.get("decision"), "allow")
            self.assertIn("sp-trim.py", res.get("overwrite", {}).get("CommandLine", ""))
            self.assertEqual(res.get("overwrite", {}).get("WaitMsBeforeAsync"), 10000)

    def test_sp_trim_max_bytes_strict_cap_and_guard_wrapped_commands(self) -> None:
        guard = _load_script("sp_guard_wrap_reg", "sp-guard.py")
        trim_mod = _load_script("sp_trim_cap_reg", "sp-trim.py")

        # F-01: early return with max_lines=1 and oversized footer must stay <= max_bytes
        long_log = Path("/tmp/very-long-log-filename-for-regression-cap-check.log")
        summary = trim_mod.format_bounded_summary("x\n" * 20, 7, long_log, max_lines=1, max_bytes=64)
        self.assertLessEqual(len(summary.encode("utf-8")), 64)
        self.assertTrue(summary.endswith("\n"))

        # H4: wrapped rtk and sp-trim.py commands must still classify test kind, sp-verify, and destructive git
        for cmd, expected in (
            ("rtk pytest", "full"),
            ("rtk pytest tests/test_a.py", "targeted"),
            ("rtk npm test", "full"),
            ("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- pytest", "full"),
            ("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- npm test -- tests/a.spec.ts", "targeted"),
            ("scripts/sp-trim.py --log-dir /tmp/logs -- python3 -B -m unittest tests/test_scripts.py -k Foo", "targeted"),
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), expected, cmd)

        self.assertTrue(guard._ran_sp_verify("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- python3 -B scripts/sp-verify.py ."))
        self.assertIsNotNone(guard.detect_destructive_git("rtk git reset --hard"))
        self.assertIsNotNone(guard.detect_destructive_git("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- git reset --hard"))

        # PostToolUse state updates on wrapped commands
        state_full = {"fullTestRuns": 0, "dirtySinceTargetedTest": True}
        guard.handle_post_tool_use(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "rtk pytest"}}},
            state_full,
        )
        self.assertEqual(state_full["fullTestRuns"], 1)
        self.assertFalse(state_full["dirtySinceTargetedTest"])

        state_targeted = {"fullTestRuns": 1, "dirtySinceTargetedTest": True}
        guard.handle_post_tool_use(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- pytest tests/test_a.py"}}},
            state_targeted,
        )
        self.assertFalse(state_targeted["dirtySinceTargetedTest"])


class TestSpMcpDashboard(unittest.TestCase):
    def test_mcp_config_and_hygiene(self) -> None:
        cfg_path = PLUGIN_ROOT / "mcp_config.json"
        self.assertTrue(cfg_path.is_file(), "mcp_config.json missing")
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        servers = cfg.get("mcpServers")
        self.assertIsInstance(servers, dict)
        self.assertEqual(len(servers), 1)
        srv = next(iter(servers.values()))
        self.assertIs(srv.get("eager"), False)
        self.assertEqual(srv.get("command"), "python3")
        self.assertEqual(
            srv.get("args"),
            ["-B", "${PLUGIN_ROOT}/scripts/sp-mcp-dashboard.py", "--data-dir", "${PLUGIN_DATA}"],
        )
        self.assertNotIn("url", srv)
        self.assertNotIn("httpUrl", srv)
        harness_mod = _load_script("sp_harness_audit_mcp", "_sp_harness_audit.py")
        chk = harness_mod._check_mcp_hygiene(PLUGIN_ROOT, config_dir=PLUGIN_ROOT)
        self.assertEqual(chk["status"], "PASS", chk)
        self.assertIn("1 mcp_config.json", chk["detail"])

    def test_dashboard_html_csp_theme_and_handshake(self) -> None:
        html_path = PLUGIN_ROOT / "assets" / "dashboard.html"
        self.assertTrue(html_path.is_file(), "assets/dashboard.html missing")
        raw = html_path.read_bytes()
        self.assertLessEqual(len(raw), 25 * 1024, f"dashboard.html too large: {len(raw)} B")
        html_txt = raw.decode("utf-8")
        self.assertIn(
            'content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\';"',
            html_txt,
        )
        for forbidden in ("http://", "https://", "//", "fetch(", "XMLHttpRequest", "WebSocket"):
            self.assertNotIn(forbidden, html_txt, f"Forbidden token {forbidden!r} in dashboard.html")
        for required in (
            "ui/initialize",
            "ui/notifications/initialized",
            "ui/notifications/host-context-changed",
            "ui/notifications/tool-result",
            "sp_refresh_dashboard",
            "tools/call",
            'data-theme="light"',
            'data-theme="dark"',
            "--color-background-primary",
            "--color-text-primary",
            "--font-sans",
            "event.source !== window.parent",
        ):
            self.assertIn(required, html_txt, f"Missing {required!r} in dashboard.html")

    def test_stdio_jsonrpc_roundtrip_and_security(self) -> None:
        script_path = PLUGIN_ROOT / "scripts" / "sp-mcp-dashboard.py"
        loc = len(script_path.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(loc, 420, f"sp-mcp-dashboard.py is {loc} LOC (> 420)")
        tree = ast.parse(script_path.read_text(encoding="utf-8"))
        stdlib = set(sys.stdlib_module_names)
        allowed_local = {"_sp_common", "_sp_harness_audit", "_sp_radar"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib | allowed_local)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib | allowed_local)

        import shutil

        synthetic_token = "csrf-secret-test-9f8e7d6c"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            fake_plugin_root = plugins_dir / "spec-pipeline"
            shutil.copytree(PLUGIN_ROOT / "scripts", fake_plugin_root / "scripts")
            shutil.copytree(PLUGIN_ROOT / "assets", fake_plugin_root / "assets")
            shutil.copytree(PLUGIN_ROOT / "config", fake_plugin_root / "config")
            shutil.copy2(PLUGIN_ROOT / "plugin.json", fake_plugin_root / "plugin.json")

            heavy = plugins_dir / "mega-cloud"
            for i in range(9):
                sd = heavy / "skills" / f"s{i}"
                sd.mkdir(parents=True, exist_ok=True)
                (sd / "SKILL.md").write_text("---\ndescription: x\n---\n", encoding="utf-8")

            ws = root / "repo"
            (ws / "docs").mkdir(parents=True, exist_ok=True)
            plan_file = ws / "docs" / "PLAN.md"
            plan_content = f"# Plan\n\n## Stage-1 - Done [x]\n- ok\n\n## Stage-2 - Open [ ]\n- token {synthetic_token}\n"
            plan_file.write_text(plan_content, encoding="utf-8")
            before_files = {str(p.relative_to(ws)): p.read_bytes() for p in ws.rglob("*") if p.is_file()}

            data_dir = root / "data"
            data_dir.mkdir(parents=True, exist_ok=True)
            (data_dir / "eval-history.jsonl").write_text(
                "\n".join([
                    json.dumps({
                        "timestamp": "2026-12-01T00:00:00+00:00",
                        "pluginVersion": "5.1.0",
                        "sessions": 10,
                        "tokensPerTask": 12000.0,
                        "coldPct": 22.5,
                        "msCPct": 14.0,
                        "avgTurns": 18.0,
                        "retries": 3,
                    }),
                    json.dumps({
                        "timestamp": "2026-12-28T00:00:00+00:00",
                        "pluginVersion": "5.2.0",
                        "sessions": 12,
                        "tokensPerTask": 9500.0,
                        "coldPct": 15.0,
                        "msCPct": 8.5,
                        "avgTurns": 14.5,
                        "retries": 1,
                    }),
                ]) + "\n",
                encoding="utf-8",
            )

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}},
                {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "ui://spec-pipeline/dashboard.html"}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "sp_open_dashboard", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "sp_refresh_dashboard", "arguments": {}}},
            ]
            env = {**os.environ, "ANTIGRAVITY_CSRF_TOKEN": synthetic_token}
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(fake_plugin_root / "scripts" / "sp-mcp-dashboard.py"),
                    "--data-dir", str(data_dir),
                    "--workspace", str(ws),
                    "--plugin-root", str(fake_plugin_root),
                ],
                input="\n".join(json.dumps(r) for r in requests) + "\n",
                text=True,
                capture_output=True,
                timeout=15,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn(synthetic_token, proc.stdout)
            self.assertNotIn(synthetic_token, proc.stderr)

            after_files = {str(p.relative_to(ws)): p.read_bytes() for p in ws.rglob("*") if p.is_file()}
            self.assertEqual(before_files, after_files)

            responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5, 6, 7])
            by_id = {r["id"]: r["result"] for r in responses}

            self.assertEqual(by_id[1]["protocolVersion"], "2025-03-26")
            self.assertEqual(by_id[2], {})

            tools = {t["name"]: t for t in by_id[3]["tools"]}
            self.assertEqual(set(tools.keys()), {"sp_open_dashboard", "sp_refresh_dashboard"})
            open_t = tools["sp_open_dashboard"]
            self.assertEqual(open_t["inputSchema"]["required"], [])
            self.assertEqual(open_t["_meta"]["ui"]["resourceUri"], "ui://spec-pipeline/dashboard.html")
            entrypoints = open_t["_meta"]["com.google.antigravity/ui"]["entrypoints"]
            self.assertEqual(
                entrypoints,
                [
                    {"type": "aux_pane", "title": "Spec Pipeline"},
                    {"type": "global", "title": "Spec Pipeline"},
                ],
            )
            refresh_t = tools["sp_refresh_dashboard"]
            self.assertEqual(refresh_t["inputSchema"]["required"], [])
            self.assertEqual(refresh_t["_meta"]["ui"]["visibility"], ["app"])

            resources = by_id[4]["resources"]
            self.assertEqual(len(resources), 1)
            self.assertEqual(resources[0]["uri"], "ui://spec-pipeline/dashboard.html")
            self.assertEqual(resources[0]["mimeType"], "text/html;profile=mcp-app")

            contents = by_id[5]["contents"]
            self.assertEqual(len(contents), 1)
            self.assertEqual(contents[0]["mimeType"], "text/html;profile=mcp-app")
            self.assertIn("sp_refresh_dashboard", contents[0]["text"])

            for call_id in (6, 7):
                res = by_id[call_id]
                self.assertFalse(res["isError"])
                self.assertTrue(res["content"][0]["text"])
                sc = res["structuredContent"]
                self.assertEqual(sc["plan"]["done"], 1)
                self.assertEqual(sc["plan"]["total"], 2)
                self.assertEqual(sc["plan"]["pending"], 1)
                self.assertEqual(sc["verify"]["status"], "PASS")
                self.assertEqual(sc["telemetry"]["msCPct"], 8.5)
                self.assertEqual(sc["telemetry"]["coldPct"], 15.0)
                self.assertTrue(sc["evalDeltas"]["available"])
                self.assertEqual(sc["evalDeltas"]["tokensPerTask"], -2500.0)
                self.assertEqual(sc["evalDeltas"]["coldPct"], -7.5)
                self.assertEqual(sc["evalDeltas"]["msCPct"], -5.5)
                self.assertEqual(sc["evalDeltas"]["retries"], -2)
                self.assertEqual(len(sc["heavyPlugins"]), 1)
                self.assertEqual(sc["heavyPlugins"][0]["plugin"], "mega-cloud")

            # F-08: workspace traversal rejected, falls back safely to default_ws
            mcp_mod = _load_script("sp_mcp_dash_ws", "sp-mcp-dashboard.py")
            self.assertEqual(mcp_mod._resolve_workspace_arg(str(ws / ".."), ws), ws.resolve())
            self.assertEqual(mcp_mod._resolve_workspace_arg(None, ws), ws.resolve())

            # F-09: radar USER_AGENT matches v5.2
            radar_mod = _load_script("sp_radar_ua", "_sp_radar.py")
            self.assertIn("5.2", radar_mod.USER_AGENT)

    def test_local_deploy_drift_detector_session_start_and_portfolio(self) -> None:
        import ast

        radar = _load_script("sp_radar_drift", "_sp_radar.py")
        hooks = _load_script("sp_session_hooks_drift", "_sp_session_hooks.py")
        audit = _load_script("sp_harness_audit_drift", "_sp_harness_audit.py")

        for fn_name in ("parse_local_deploy", "detect_local_deploy_drift", "build_local_drift_badge", "format_local_drift_cell"):
            self.assertTrue(callable(getattr(radar, fn_name, None)), f"Missing helper: {fn_name}")

        def _snapshot(base: Path) -> dict[str, bytes]:
            return {
                fp.relative_to(base).as_posix(): fp.read_bytes()
                for fp in sorted(base.rglob("*"))
                if fp.is_file()
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # Missing / unconfigured / fenced / malformed AGENTS.md
            empty_repo = root / "empty"
            empty_repo.mkdir()
            self.assertIsNone(radar.parse_local_deploy(empty_repo / "AGENTS.md"))
            self.assertEqual(radar.detect_local_deploy_drift(empty_repo)["status"], "UNCONFIGURED")
            self.assertEqual(radar.build_local_drift_badge(empty_repo), "")

            fenced_repo = root / "fenced"
            fenced_repo.mkdir()
            (fenced_repo / "AGENTS.md").write_text(
                "# Fenced\n```md\n- **Local-Deploy:** `scripts/sync.sh` -> `/tmp/nope`\n```\n"
                "~~~\nLocal-Deploy: make install -> /tmp/nope2\n~~~\n"
                "- **Local-Deploy:** missing-arrow-here\n"
                "- **Local-Deploy:** scripts/sync.sh ->   \n",
                encoding="utf-8",
            )
            self.assertIsNone(radar.parse_local_deploy(fenced_repo / "AGENTS.md"))

            # Directory mode: parse, MISSING, SYNCED (with ignored entries), DRIFT (mod/add/extra)
            dir_repo = root / "dir-repo"
            dir_target = root / "dir-target"
            (dir_repo / "scripts").mkdir(parents=True)
            (dir_repo / "docs").mkdir(parents=True)
            (dir_repo / ".git").mkdir()
            (dir_repo / ".vscode").mkdir()
            (dir_repo / "__pycache__").mkdir()
            (dir_repo / ".pytest_cache").mkdir()
            (dir_repo / "AGENTS.md").write_text(
                f"# DirRepo\n- **Project-Code:** `DIR`\n- **Local-Deploy:** `scripts/sync.sh` -> `{dir_target}`\n",
                encoding="utf-8",
            )
            (dir_repo / "scripts" / "app.py").write_text("print('v1')\n", encoding="utf-8")
            (dir_repo / "docs" / "PLAN.md").write_text("# Plan src\n", encoding="utf-8")
            (dir_repo / ".DS_Store").write_bytes(b"src-ds")
            (dir_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (dir_repo / ".vscode" / "settings.json").write_text("{}\n", encoding="utf-8")
            (dir_repo / "__pycache__" / "app.pyc").write_bytes(b"\x00\x01")
            (dir_repo / ".pytest_cache" / "README.md").write_text("cache\n", encoding="utf-8")

            parsed_dir = radar.parse_local_deploy(dir_repo / "AGENTS.md")
            self.assertEqual(parsed_dir["mode"], "dir")
            self.assertEqual(parsed_dir["cmd"], "scripts/sync.sh")
            self.assertEqual(parsed_dir["target"], str(dir_target))

            # Whole RHS in backticks also parses cleanly
            inline_agents = root / "inline_agents.md"
            inline_agents.write_text(f"- Local-Deploy: `scripts/sync.sh -> {dir_target}`\n", encoding="utf-8")
            self.assertEqual(radar.parse_local_deploy(inline_agents)["target"], str(dir_target))

            with mock.patch("subprocess.run", side_effect=AssertionError("no subprocess")), mock.patch(
                "subprocess.Popen", side_effect=AssertionError("no subprocess")
            ):
                # Missing target directory
                miss = radar.detect_local_deploy_drift(dir_repo)
                self.assertEqual(miss["status"], "MISSING")
                self.assertEqual(miss["driftCount"], 0)
                self.assertEqual(radar.format_local_drift_cell(miss), "MISSING")

                # Synced target with differing ignored metadata/caches
                (dir_target / "scripts").mkdir(parents=True)
                (dir_target / "docs").mkdir(parents=True)
                (dir_target / "AGENTS.md").write_bytes((dir_repo / "AGENTS.md").read_bytes())
                (dir_target / "scripts" / "app.py").write_bytes((dir_repo / "scripts" / "app.py").read_bytes())
                (dir_target / ".deploy-meta.json").write_text('{"version":"1.0"}\n', encoding="utf-8")
                (dir_target / "docs" / "PLAN.md").write_text("# Plan dst\n", encoding="utf-8")
                (dir_target / ".DS_Store").write_bytes(b"dst-ds")

                synced = radar.detect_local_deploy_drift(dir_repo)
                self.assertEqual(synced["status"], "SYNCED")
                self.assertEqual(synced["driftCount"], 0)
                self.assertEqual(synced["driftedFiles"], [])
                self.assertEqual(radar.format_local_drift_cell(synced), "SYNCED")
                self.assertEqual(radar.build_local_drift_badge(dir_repo), "")

                # Modified + source-only + target-only -> DRIFT(3)
                (dir_repo / "scripts" / "app.py").write_text("print('v2')\n", encoding="utf-8")
                (dir_repo / "scripts" / "new.py").write_text("x = 1\n", encoding="utf-8")
                (dir_target / "stale.txt").write_text("old\n", encoding="utf-8")
                before_dir = _snapshot(root)
                drifted = radar.detect_local_deploy_drift(dir_repo)
                self.assertEqual(drifted["status"], "DRIFT")
                self.assertEqual(drifted["driftCount"], 3)
                self.assertEqual(drifted["driftedFiles"], ["scripts/app.py", "scripts/new.py", "stale.txt"])
                self.assertEqual(radar.format_local_drift_cell(drifted), "DRIFT(3)")
                self.assertEqual(_snapshot(root), before_dir)

            # File-pair mode: single and comma-separated pairs + traversal guard
            pair_repo = root / "pair-repo"
            pair_dst = root / "pair-dst"
            pair_repo.mkdir()
            (pair_repo / "a.py").write_text("A = 1\n", encoding="utf-8")
            (pair_repo / "b.py").write_text("B = 1\n", encoding="utf-8")
            outside_secret = root / "outside.py"
            outside_secret.write_text("SECRET = 1\n", encoding="utf-8")
            (pair_repo / "AGENTS.md").write_text(
                f"# PairRepo\n- **Project-Code:** `PAIR`\n"
                f"- **Local-Deploy:** `./install.sh` -> `a.py:{pair_dst / 'a.py'}`, `b.py:{pair_dst / 'b.py'}`\n",
                encoding="utf-8",
            )
            parsed_pairs = radar.parse_local_deploy(pair_repo / "AGENTS.md")
            self.assertEqual(parsed_pairs["mode"], "pairs")
            self.assertEqual(len(parsed_pairs["pairs"]), 2)

            # All destinations missing -> MISSING
            self.assertEqual(radar.detect_local_deploy_drift(pair_repo)["status"], "MISSING")

            # One synced, one missing -> DRIFT(1)
            pair_dst.mkdir()
            (pair_dst / "a.py").write_text("A = 1\n", encoding="utf-8")
            p_one_miss = radar.detect_local_deploy_drift(pair_repo)
            self.assertEqual(p_one_miss["status"], "DRIFT")
            self.assertEqual(p_one_miss["driftCount"], 1)
            self.assertEqual(p_one_miss["driftedFiles"], ["b.py"])

            # Both synced -> SYNCED
            (pair_dst / "b.py").write_text("B = 1\n", encoding="utf-8")
            self.assertEqual(radar.detect_local_deploy_drift(pair_repo)["status"], "SYNCED")

            # One modified -> DRIFT(1)
            (pair_dst / "b.py").write_text("B = 2\n", encoding="utf-8")
            p_mod = radar.detect_local_deploy_drift(pair_repo)
            self.assertEqual(p_mod["status"], "DRIFT")
            self.assertEqual(p_mod["driftCount"], 1)
            self.assertEqual(p_mod["driftedFiles"], ["b.py"])

            # Single file pair (no comma) + relative src traversal rejected safely
            trav_repo = root / "trav-repo"
            trav_repo.mkdir()
            (trav_repo / "AGENTS.md").write_text(
                f"- Local-Deploy: `./sync.sh` -> `../outside.py:{pair_dst / 'outside.py'}`\n",
                encoding="utf-8",
            )
            (pair_dst / "outside.py").write_text("SECRET = 1\n", encoding="utf-8")
            self.assertEqual(radar.parse_local_deploy(trav_repo / "AGENTS.md")["mode"], "pairs")
            trav_res = radar.detect_local_deploy_drift(trav_repo)
            self.assertEqual(trav_res["status"], "DRIFT")
            self.assertEqual(trav_res["driftCount"], 1)

            # SessionStart badge integration (zero-token user_markdown ONLY on drift/missing)
            pr = root / "plugins" / "spec-pipeline"
            (pr / "config").mkdir(parents=True)
            (pr / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": "2026-12-28"}), encoding="utf-8")
            dd = root / "sp-data"
            dd.mkdir()
            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0}}
            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                # Synced -> no metadata badge
                ok_ws = root / "ok-ws"
                ok_dst = root / "ok-dst"
                ok_ws.mkdir()
                ok_dst.mkdir()
                (ok_ws / "AGENTS.md").write_text(
                    f"- **Local-Deploy:** `./sync.sh` -> `{ok_dst}`\n", encoding="utf-8"
                )
                (ok_dst / "AGENTS.md").write_bytes((ok_ws / "AGENTS.md").read_bytes())
                out_ok = hooks.handle_session_start({"workspacePaths": [str(ok_ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_ok["injectSteps"][0]["systemMessage"])

                # Drifted -> user_markdown badge, skeleton <= 600 B and clean
                out_drift = hooks.handle_session_start({"workspacePaths": [str(dir_repo)]}, policy, pr, False)
                sm = out_drift["injectSteps"][0]["systemMessage"]
                self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
                self.assertNotIn("Local deploy", sm["systemMessage"])
                md = sm["metadata"]["user_markdown"]
                self.assertIn("3 files", md)
                self.assertIn("scripts/sync.sh", md)

                # Singular noun for 1 drifted file
                self.assertIn("1 file", radar.build_local_drift_badge(pair_repo))
                self.assertNotIn("1 files", radar.build_local_drift_badge(pair_repo))

                # Missing target -> badge emitted
                miss_ws = root / "miss-ws"
                miss_ws.mkdir()
                (miss_ws / "AGENTS.md").write_text(
                    f"- **Local-Deploy:** `./setup.sh` -> `{root / 'absent'}`\n", encoding="utf-8"
                )
                out_miss = hooks.handle_session_start({"workspacePaths": [str(miss_ws)]}, policy, pr, False)
                miss_md = out_miss["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
                self.assertIn("missing", miss_md.lower())
                self.assertIn("./setup.sh", miss_md)

                # Subagent skipped
                self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(dir_repo)]}, policy, pr, True), {})

            # Portfolio integration: Installed column & localDeploy JSON field (zero subprocess, read-only)
            p_roots = root / "portfolio"
            p_roots.mkdir()
            r_unconf = p_roots / "r-unconf"
            (r_unconf / "tests").mkdir(parents=True)
            (r_unconf / "AGENTS.md").write_text("- **Project-Code:** `UNC`\n", encoding="utf-8")
            (r_unconf / "app.py").write_text("X = 1\n", encoding="utf-8")
            (r_unconf / "tests" / "test_ok.py").write_text("import unittest\n", encoding="utf-8")

            r_sync = p_roots / "r-sync"
            t_sync = root / "t-sync"
            r_sync.mkdir()
            t_sync.mkdir()
            (r_sync / "AGENTS.md").write_text(f"- **Project-Code:** `SYN`\n- **Local-Deploy:** `./s.sh` -> `{t_sync}`\n", encoding="utf-8")
            (t_sync / "AGENTS.md").write_bytes((r_sync / "AGENTS.md").read_bytes())

            r_drift = p_roots / "r-drift"
            t_drift = root / "t-drift"
            r_drift.mkdir()
            t_drift.mkdir()
            (r_drift / "AGENTS.md").write_text(f"- **Project-Code:** `DRF`\n- **Local-Deploy:** `./d.sh` -> `{t_drift}`\n", encoding="utf-8")
            (r_drift / "one.py").write_text("1\n", encoding="utf-8")
            (r_drift / "two.py").write_text("2\n", encoding="utf-8")
            (t_drift / "AGENTS.md").write_bytes((r_drift / "AGENTS.md").read_bytes())

            r_miss = p_roots / "r-miss"
            r_miss.mkdir()
            (r_miss / "AGENTS.md").write_text(f"- **Project-Code:** `MIS`\n- **Local-Deploy:** `./m.sh` -> `{root / 'no-such-target'}`\n", encoding="utf-8")

            before_port = _snapshot(p_roots)
            with mock.patch("subprocess.run", side_effect=AssertionError("no subprocess")), mock.patch(
                "subprocess.Popen", side_effect=AssertionError("no subprocess")
            ):
                rep = audit.collect_portfolio_report([p_roots])
                md_port = audit.format_portfolio_markdown(rep)
            self.assertEqual(_snapshot(p_roots), before_port)
            by_name = {r["name"]: r for r in rep["repos"]}
            self.assertEqual(by_name["r-unconf"]["localDeploy"]["status"], "UNCONFIGURED")
            self.assertTrue(by_name["r-unconf"]["gates"]["full"])
            self.assertEqual(by_name["r-sync"]["localDeploy"]["status"], "SYNCED")
            self.assertEqual(by_name["r-drift"]["localDeploy"]["status"], "DRIFT")
            self.assertEqual(by_name["r-drift"]["localDeploy"]["driftCount"], 2)
            self.assertEqual(by_name["r-miss"]["localDeploy"]["status"], "MISSING")
            self.assertIn("| Installed |", md_port)
            self.assertIn("| `r-unconf` | `UNC` | `-` | - |", md_port)
            self.assertIn("| `r-sync` | `SYN` | `-` | SYNCED |", md_port)
            self.assertIn("| `r-drift` | `DRF` | `-` | DRIFT(2) |", md_port)
            self.assertIn("| `r-miss` | `MIS` | `-` | MISSING |", md_port)
            self.assertEqual(radar.format_local_drift_cell(None), "-")
            self.assertEqual(radar.format_local_drift_cell({"status": "UNKNOWN"}), "-")

        # SEC-005: no hardcoded deploy/hook names, no subprocess, no writes in drift helpers, script count = 21
        radar_src = (PLUGIN_ROOT / "scripts" / "_sp_radar.py").read_text(encoding="utf-8")
        for forbidden in ("deploy-local.sh", "hooks.json", "agy-security-guard"):
            self.assertNotIn(forbidden, radar_src)
        radar_tree = ast.parse(radar_src)
        for node in radar_tree.body:
            if isinstance(node, ast.Import):
                self.assertNotIn("subprocess", [a.name for a in node.names])
            if isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "subprocess")
            if isinstance(node, ast.FunctionDef) and node.name in {
                "parse_local_deploy",
                "detect_local_deploy_drift",
                "build_local_drift_badge",
                "format_local_drift_cell",
            }:
                seg = ast.get_source_segment(radar_src, node) or ""
                for write_tok in ("atomic_write_text", "write_text", "write_bytes", ".unlink(", "os.remove"):
                    self.assertNotIn(write_tok, seg)

        # Script count & LOC caps
        py_scripts = sorted((PLUGIN_ROOT / "scripts").glob("*.py"))
        self.assertEqual(len(py_scripts), 21)
        for sp in py_scripts:
            self.assertLessEqual(len(sp.read_text(encoding="utf-8").splitlines()), 800, f"{sp.name} > 800 LOC")
        self.assertLessEqual(len(radar_src.splitlines()), 680)
        self.assertLessEqual(len((PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8").splitlines()), 750)
        self.assertLessEqual(len((PLUGIN_ROOT / "scripts" / "_sp_harness_audit.py").read_text(encoding="utf-8").splitlines()), 760)


if __name__ == "__main__":
    unittest.main()
