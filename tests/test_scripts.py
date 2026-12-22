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
        self.assertEqual(pj.get("version"), "5.0.0")
        self.assertLessEqual(len(pj.get("suggestedPrompts", [])), 3)
        self.assertFalse((PLUGIN_ROOT / ".DS_Store").exists())

        skills = {p.name for p in (PLUGIN_ROOT / "skills").iterdir() if p.is_dir()}
        self.assertEqual(
            skills,
            {"sp-blueprint", "sp-build", "sp-debug", "sp-discover", "sp-plan", "sp-ship", "sp-sync", "sp-update"},
        )
        agents = {p.name for p in (PLUGIN_ROOT / "agents").iterdir() if p.is_file()}
        self.assertEqual(agents, {"sp-cold-eyes.md", "sp-wave-worker.md"})
        scripts = {p.name for p in (PLUGIN_ROOT / "scripts").glob("*.py")}
        self.assertEqual(
            scripts,
            {
                "_sp_audit_tools.py", "_sp_common.py", "_sp_context.py", "_sp_repomap.py",
                "_sp_session_hooks.py", "_sp_symbols.py", "_sp_waves.py",
                "sp-audit-prep.py", "sp-context.py", "sp-guard.py", "sp-preflight.py", "sp-update.py", "sp-verify.py", "sp-wave-runner.py",
            },
        )
        self.assertEqual(len(scripts), 14)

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
            if path.suffix in (".md", ".py", ".js", ".css", ".html", ".json", ".yml", ".svg"):
                txt = path.read_text(encoding="utf-8", errors="replace")
                for needle in banned:
                    self.assertNotIn(needle, txt, f"Banned token {needle!r} in {path}")
                self.assertIsNone(local_user_re.search(txt), f"Local macOS user path in {path}")
                self.assertIsNone(guided_re.search(txt), f"Stale 'guided' token in {path}")
                self.assertIsNone(emoji_re.search(txt), f"Emoji character found in {path}")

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
            with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/composer" if n == "composer" else None):
                info = waves.detect_gate_commands(repo)
            self.assertIn("composer run analyse --no-interaction", info["full"])
            self.assertIn("composer run test --no-interaction", info["full"])
            self.assertEqual(info["fast"], ["composer run test --no-interaction"])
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
        core = [PLUGIN_ROOT / "rules" / "AGENTS.md", PLUGIN_ROOT / "references" / "verticals.md"]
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
                {"repo_root": str(repo), "gate_full": [gate_cmd], "worker_model": "flash", "gate_timeout": 45, "run_final_sync": False},
                agent,
            )
            self.assertIsNone(report["haltedReason"], report)
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(calls, [("Wave Stage-1", "flash"), ("Continue Stage-1", "flash"), ("Fix Stage-1", "pro")])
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


class TestV5SessionHooksAndUpdate(unittest.TestCase):
    def _write_transcript(self, path: Path, events: list[dict]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    def test_pre_invocation_thresholds_debounce_and_subagent_skip(self) -> None:
        hooks = _load_script("sp_session_hooks_t1", "_sp_session_hooks.py")
        policy = {"limits": {
            "contextWindowTokens": 500_000,
            "contextWarnTokens": 120_000,
            "contextHighTokens": 250_000,
            "contextCriticalTokens": 400_000,
            "enableContextNotice": True,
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

            # 168K (34%): warn user_markdown only, 0 model tokens
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 68_000, "cache_read_tokens": 100_000},
            ])
            out, _ = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm = out["injectSteps"][0]["systemMessage"]
            self.assertEqual(sm["systemMessage"], "")
            self.assertIn("168K / 500K (34%", sm["metadata"]["user_markdown"])
            self.assertIn("NEW CHAT (or run /compact)", sm["metadata"]["user_markdown"])
            self.assertNotIn("Fork", sm["metadata"]["user_markdown"])

            # 284K (57%): high user_markdown + 1-time debounced systemMessage
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 84_000, "cache_read_tokens": 200_000},
            ])
            out1, changed1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm1 = out1["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed1)
            self.assertIn("284K / 500K (57%", sm1["metadata"]["user_markdown"])
            self.assertIn("NEW CHAT", sm1["systemMessage"])

            out2, changed2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed2)
            self.assertEqual(out2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 432K (86%): critical
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 132_000, "cache_read_tokens": 300_000},
            ])
            out3, changed3 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm3 = out3["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed3)
            self.assertIn("CRITICAL: 432K / 500K (86%", sm3["metadata"]["user_markdown"])
            self.assertIn("NEW CHAT", sm3["systemMessage"])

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
        policy = {"limits": {"enableMcpCheck": True, "globalMcpAllowlist": ["cloudflare", "gsheets"]}}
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
            mk_mcp("gsheets", "gsheets", False)

            ws_decl = root / "ws_decl"
            ws_decl.mkdir()
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: `site-db`, site-api\n", encoding="utf-8")
            out = hooks.handle_session_start({"workspacePaths": [str(ws_decl)]}, policy, sp_dir, False)
            sm = out["injectSteps"][0]["systemMessage"]
            self.assertEqual(sm["systemMessage"], "")
            md = sm["metadata"]["user_markdown"]
            self.assertIn("[site-db](customization://site-db)", md)
            self.assertIn("site-api (not installed)", md)
            self.assertIn("[bar-api](customization://bar-api)", md)
            self.assertNotIn("cloudflare", md)
            self.assertNotIn("gsheets", md)

            # F2: ignore parenthetical prose and inline comments in MCP declaration
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: `site-db` (for local DB) # project note\n", encoding="utf-8")
            self.assertEqual(hooks.parse_declared_mcp_plugins(ws_decl / "AGENTS.md"), ["site-db"])

            # Silent when no MCP: line declared
            ws_none = root / "ws_none"
            ws_none.mkdir()
            (ws_none / "AGENTS.md").write_text("# Agents\n```md\nMCP: ignored-in-fence\n```\n", encoding="utf-8")
            self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(ws_none)]}, policy, sp_dir, False), {})

            # Silent when aligned
            (plugins_dir / "site-db" / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (plugins_dir / "bar-api" / "plugin.json").write_text(json.dumps({"name": "bar-api", "disabled": True}), encoding="utf-8")
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: site-db\n", encoding="utf-8")
            self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(ws_decl)]}, policy, sp_dir, False), {})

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
            "contextHighTokens": 250_000,
            "contextCriticalTokens": 400_000,
            "enableContextNotice": True,
            "enablePreflightCheck": True,
            "globalMcpAllowlist": ["cloudflare", "gsheets"],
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

            # Missing hooks.json -> not_configured, silent
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "not_configured")
            self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False), {})

            # Enabled -> silent on SessionStart, READY + ENABLED in sp-preflight
            hooks_file.write_text(json.dumps({"mcp-readonly-guard": {"enabled": True}}), encoding="utf-8")
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "enabled")
            self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False), {})
            ok_proc = run_script("sp-preflight.py", [str(repo), "--plugin-root", str(fake_sp), "--strict"])
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertIn("Global Guard: ENABLED (mcp-readonly-guard)", ok_proc.stdout)

            # Disabled -> SessionStart user_markdown warning, PreInvocation warning, sp-preflight WARN exit 1
            hooks_file.write_text(json.dumps({"mcp-readonly-guard": {"enabled": False}}), encoding="utf-8")
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "disabled")
            ss_out = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            sm = ss_out["injectSteps"][0]["systemMessage"]
            self.assertEqual(sm["systemMessage"], "")
            self.assertIn("DISABLED", sm["metadata"]["user_markdown"])
            pi_out, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}, False, fake_sp,
            )
            self.assertIn("DISABLED", pi_out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"])
            warn_proc = run_script("sp-preflight.py", [str(repo), "--plugin-root", str(fake_sp), "--strict"])
            self.assertEqual(warn_proc.returncode, 1, warn_proc.stdout + warn_proc.stderr)
            self.assertIn("Global Guard: DISABLED (mcp-readonly-guard)", warn_proc.stdout)


if __name__ == "__main__":
    unittest.main()
