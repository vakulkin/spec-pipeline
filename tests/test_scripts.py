#!/usr/bin/env python3
"""Zero-dependency regression test suite for Spec Pipeline v4.1 scripts and plugin contracts."""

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
            self.assertEqual(stop2.get("decision"), "continue")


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
                "const MAX_TAG_NAME_LEN = 120;\nexport const q = { pageSize: 500 };\n",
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
            self.assertTrue(any(h["kind"] == "pageSize:1000" for h in hits["magic_limits"]))
            self.assertTrue(any(h["kind"] == "MAX_TAG_NAME_LEN=120" for h in hits["magic_limits"]))
            dead_tokens = {h["token"] for h in hits["unused_css_tokens"]}
            self.assertIn("--brand-dead", dead_tokens)
            self.assertNotIn("--brand-used", dead_tokens)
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
            self.assertEqual(json.loads(scoped_proc.stdout)["hits"]["unused_css_tokens"], [])

            ext_proc = run_script(
                "sp-audit-prep.py",
                ["crosscut", str(repo), "--lens", "all", "--json"],
                env={"PATH": "/nonexistent-bin-dir"},
            )
            self.assertEqual(ext_proc.returncode, 0, ext_proc.stderr)
            ext_res = json.loads(ext_proc.stdout)["externalScanners"]
            self.assertEqual({r["tool"] for r in ext_res}, {"jscpd", "gitleaks", "semgrep"})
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
            self.assertIn("node_modules/*", worker_md)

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
        self.assertEqual(pj.get("version"), "4.1.0")
        self.assertLessEqual(len(pj.get("suggestedPrompts", [])), 3)
        self.assertFalse((PLUGIN_ROOT / ".DS_Store").exists())

        skills = {p.name for p in (PLUGIN_ROOT / "skills").iterdir() if p.is_dir()}
        self.assertEqual(
            skills,
            {"sp-blueprint", "sp-build", "sp-debug", "sp-discover", "sp-init", "sp-plan", "sp-refactor", "sp-ship", "sp-sync"},
        )
        agents = {p.name for p in (PLUGIN_ROOT / "agents").iterdir() if p.is_file()}
        self.assertEqual(agents, {"sp-cold-eyes.md", "sp-wave-worker.md"})
        scripts = {p.name for p in (PLUGIN_ROOT / "scripts").glob("*.py")}
        self.assertEqual(
            scripts,
            {"_sp_audit_tools.py", "_sp_common.py", "_sp_context.py", "_sp_repomap.py", "_sp_symbols.py", "_sp_waves.py", "sp-audit-prep.py", "sp-context.py", "sp-guard.py", "sp-repomap.py", "sp-verify.py", "sp-wave-runner.py"},
        )

        for removed in (
            "CORE.md",
            "templates",
            "agents/sp-architect.md",
            "skills/sp-review",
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
        self.assertLessEqual(len(rules_bytes), 2048, f"rules/AGENTS.md too big: {len(rules_bytes)} B")
        self.assertFalse(rules_bytes.decode("utf-8").lstrip().startswith("---"))
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", rules_bytes.decode("utf-8")), "Cyrillic text in rules/AGENTS.md")

        vert_bytes = (PLUGIN_ROOT / "references" / "verticals.md").read_bytes()
        self.assertLessEqual(len(vert_bytes), 4500, f"references/verticals.md too big: {len(vert_bytes)} B")

        banned = (
            "/Users/antonvakulov/",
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
        guided_re = re.compile(r"\bguided\b")
        for path in PLUGIN_ROOT.rglob("*"):
            if not path.is_file() or {"tests", "__pycache__", ".git"} & set(path.parts):
                continue
            if path.suffix in (".md", ".py", ".js", ".css", ".html", ".json", ".yml", ".svg"):
                txt = path.read_text(encoding="utf-8", errors="replace")
                for needle in banned:
                    self.assertNotIn(needle, txt, f"Banned token {needle!r} in {path}")
                self.assertIsNone(guided_re.search(txt), f"Stale 'guided' token in {path}")

        for path in (PLUGIN_ROOT / "scripts").glob("*.py"):
            loc = len(path.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, 800, f"{path.name} is {loc} LOC (> 800)")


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
            info = waves.detect_gate_commands(repo)
            self.assertIn("composer run analyse", info["full"])
            self.assertIn("composer run test", info["full"])
            self.assertEqual(info["fast"], ["composer run test"])
            self.assertFalse(any("unittest" in c for c in info["full"]))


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
        gate_halt = src.index("if not gate_res[\"passed\"]:\n            halted_reason = f\"{sid}_gate_failed\"")
        self.assertEqual(src.count("waves.mark_stage_done("), 1)
        self.assertGreater(src.index("waves.mark_stage_done("), gate_halt)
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
        self.assertIn('worker_model="flash"', readme)
        self.assertNotIn('worker_model="inherit"', readme)
        names = sorted(p.name for p in (PLUGIN_ROOT / "scripts").glob("*.py"))
        self.assertIn(f"`{len(names)}` zero-dep Python scripts", readme)
        self.assertIn(f"Modules (`{len(names)}`)", readme)
        for n in names:
            self.assertIn(f"`{n}`", readme)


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
        from _sp_audit_tools import _resolve_ts_configs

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
        self.assertEqual(guard._target_key("edit_file", {"TargetFile": "a/b.py"}), "edit_file:a/b.py")
        self.assertEqual(guard._target_key("write_file", {"path": "c.py"}), "write_file:c.py")
        self.assertEqual(guard._target_key("edit_file", {"Path": "d.py"}), "edit_file:d.py")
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

    def test_experience_index_cards_exist(self) -> None:
        idx = json.loads((PLUGIN_ROOT / "experience" / "index.json").read_text(encoding="utf-8"))
        ids = {c["id"] for c in idx["cards"]}
        self.assertEqual(ids, {"macos-sandbox", "sqlite-wasm-opfs", "php-static", "vue-vite", "react"})
        for card in idx["cards"]:
            card_path = PLUGIN_ROOT / card["file"]
            self.assertTrue(card_path.is_file(), card["file"])
            self.assertLessEqual(card_path.stat().st_size, 1536, card["file"])
            self.assertTrue(card["triggers"])

    def test_core_prompts_are_stack_agnostic(self) -> None:
        forbidden = ("en.ts", "ru.ts", "Comlink", "OPFS", "UI Lab", "Playwright", "Zod")
        core = [PLUGIN_ROOT / "rules" / "AGENTS.md", PLUGIN_ROOT / "references" / "verticals.md"]
        core += sorted((PLUGIN_ROOT / "agents").glob("*.md"))
        core += sorted((PLUGIN_ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(core), 13)
        for path in core:
            txt = path.read_text(encoding="utf-8")
            for needle in forbidden:
                self.assertNotIn(needle, txt, f"Stack-specific token {needle!r} in {path}")


if __name__ == "__main__":
    unittest.main()
