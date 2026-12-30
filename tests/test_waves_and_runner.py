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

                rep, _ = _run_runner(
                    {"repo_root": str(repo), "data_dir": str(dd), "gate_full": ["true"], "run_final_sync": False},
                    _never,
                )
                self.assertEqual(rep["haltedReason"], "invalid_model_config", label)
                self.assertIn("limits.model", rep["haltedDetail"], label)
                self.assertNotIn("flash", rep["completed"])
                self.assertFalse(called, label)

            # Explicit legacy arg also fails fast mentioning limits.models
            rep_arg, _ = _run_runner(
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
                rep, _ = _run_runner(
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
                rep_f, _ = _run_runner(
                    {"repo_root": str(repo), "max_retries": 0, "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True},
                    _fail_agent,
                )
            self.assertEqual(rep_f["haltedReason"], "Stage-1+Stage-2_gate_failed")
            self.assertEqual(rep_f["completed"], [])
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-2"))

    def test_parallel_batch_retry_attribution_and_multi_attempt_briefings(self) -> None:
        plan_par = (
            "# Plan\n\n"
            "## Stage-1 [ ] One\nParallel: safe\nTarget files:\n- `src/a.py`\n\n"
            "## Stage-2 [ ] Two\nParallel: safe\nTarget files:\n- `src/b.py`\n"
        )

        # Case 1: Single-stage match in parallel batch (only Stage-1 gets retry note & file)
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan=plan_par)
            gate_n = {"n": 0}

            def _gate(_r, _p, _c, timeout_sec=120):
                gate_n["n"] += 1
                if gate_n["n"] == 1:
                    return {"passed": False, "failedCmd": "pytest", "failedSegment": "pytest", "results": [{"cmd": "pytest", "exitCode": 1, "passed": False, "elapsedSec": 0.01}], "errorTail": "err in src/a.py"}
                return {"passed": True, "failedCmd": None, "failedSegment": "", "results": [{"cmd": "pytest", "exitCode": 0, "passed": True, "elapsedSec": 0.01}], "errorTail": ""}

            async def _agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role == "Wave Stage-1":
                    return {"status": "done", "summary": "did a", "blocker": "", "changed_files": ["src/a.py"], "briefing": {"what": "Added A", "why": "Need A", "approach": "Direct", "nuances": "Note A"}}
                if role == "Wave Stage-2":
                    return {"status": "done", "summary": "did b", "blocker": "", "changed_files": ["src/b.py"], "briefing": {"what": "Added B", "why": "Need B", "approach": "Direct", "nuances": "Note B"}}
                if role == "Fix Stage-1+Stage-2":
                    return {"status": "done", "summary": "fixed typo in src/a.py", "blocker": "", "changed_files": ["src/a.py"]}
                return "ok"

            with mock.patch.object(waves, "run_deterministic_gate", side_effect=_gate):
                rep, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True}, _agent)
            self.assertIsNone(rep["haltedReason"], rep)
            briefings = rep["stageBriefings"]
            self.assertEqual(len(briefings), 2)
            self.assertIn("Retry fix: fixed typo in src/a.py", briefings[0]["nuances"])
            self.assertEqual(briefings[0]["changedFiles"], ["src/a.py"])
            self.assertNotIn("Retry fix:", briefings[1]["nuances"])
            self.assertEqual(briefings[1]["changedFiles"], ["src/b.py"])

        # Case 2: Multi-stage split + path normalization without cross-contamination
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan=plan_par)
            gate_n = {"n": 0}

            def _gate(_r, _p, _c, timeout_sec=120):
                gate_n["n"] += 1
                if gate_n["n"] == 1:
                    return {"passed": False, "failedCmd": "pytest", "failedSegment": "pytest", "results": [{"cmd": "pytest", "exitCode": 1, "passed": False, "elapsedSec": 0.01}], "errorTail": "err in both"}
                return {"passed": True, "failedCmd": None, "failedSegment": "", "results": [{"cmd": "pytest", "exitCode": 0, "passed": True, "elapsedSec": 0.01}], "errorTail": ""}

            async def _agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role == "Wave Stage-1":
                    return {"status": "done", "summary": "did a", "blocker": "", "changed_files": ["src/a.py"]}
                if role == "Wave Stage-2":
                    return {"status": "done", "summary": "did b", "blocker": "", "changed_files": ["src/b.py"]}
                if role == "Fix Stage-1+Stage-2":
                    return {"status": "done", "summary": "fixed both", "blocker": "", "changed_files": ["./src/a.py", str(repo / "src/b.py")]}
                return "ok"

            with mock.patch.object(waves, "run_deterministic_gate", side_effect=_gate):
                rep, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True}, _agent)
            self.assertIsNone(rep["haltedReason"], rep)
            briefings = rep["stageBriefings"]
            self.assertEqual(len(briefings), 2)
            self.assertIn("Retry fix: fixed both", briefings[0]["nuances"])
            self.assertEqual(briefings[0]["changedFiles"], ["src/a.py"])
            self.assertIn("Retry fix: fixed both", briefings[1]["nuances"])
            self.assertEqual(briefings[1]["changedFiles"], ["src/b.py"])

        # Case 3: Unattributed file & empty changed_files emit batch-level retry briefing
        for fix_files, note in ((["src/shared.py"], "fixed shared"), ([], "fixed env")):
            with self.subTest(fix_files=fix_files):
                with tempfile.TemporaryDirectory() as td:
                    repo = _init_feature_repo(td, plan=plan_par)
                    gate_n = {"n": 0}

                    def _gate(_r, _p, _c, timeout_sec=120):
                        gate_n["n"] += 1
                        if gate_n["n"] == 1:
                            return {"passed": False, "failedCmd": "pytest", "failedSegment": "pytest", "results": [{"cmd": "pytest", "exitCode": 1, "passed": False, "elapsedSec": 0.01}], "errorTail": "shared err"}
                        return {"passed": True, "failedCmd": None, "failedSegment": "", "results": [{"cmd": "pytest", "exitCode": 0, "passed": True, "elapsedSec": 0.01}], "errorTail": ""}

                    async def _agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                        if role == "Wave Stage-1":
                            return {"status": "done", "summary": "did a", "blocker": "", "changed_files": ["src/a.py"]}
                        if role == "Wave Stage-2":
                            return {"status": "done", "summary": "did b", "blocker": "", "changed_files": ["src/b.py"]}
                        if role == "Fix Stage-1+Stage-2":
                            return {"status": "done", "summary": note, "blocker": "", "changed_files": fix_files}
                        return "ok"

                    with mock.patch.object(waves, "run_deterministic_gate", side_effect=_gate):
                        rep, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True}, _agent)
                    self.assertIsNone(rep["haltedReason"], rep)
                    briefings = rep["stageBriefings"]
                    self.assertEqual(len(briefings), 3)
                    for b in briefings[:2]:
                        self.assertNotIn("Retry fix:", b["nuances"])
                        self.assertNotIn("src/shared.py", b["changedFiles"])
                    b_batch = briefings[2]
                    self.assertEqual(b_batch["stage"], "Stage-1+Stage-2")
                    self.assertEqual(b_batch["heading"], "Batch Retry (Stage-1+Stage-2)")
                    self.assertEqual(b_batch["what"], note)
                    self.assertEqual(b_batch["summary"], note)
                    self.assertIn("Batch-level retry fix", b_batch["nuances"])
                    self.assertEqual(b_batch["changedFiles"], fix_files)

        # Case 4: Multi-attempt / progress-bonus retry preserves all attempts
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan=plan_par)
            gate_n = {"n": 0}
            fix_n = {"n": 0}

            def _gate(_r, _p, _c, timeout_sec=120):
                gate_n["n"] += 1
                if gate_n["n"] == 1:
                    return {"passed": False, "failedCmd": "lint", "failedSegment": "lint", "results": [{"cmd": "lint", "exitCode": 1, "passed": False, "elapsedSec": 0.01}], "errorTail": "lint err"}
                if gate_n["n"] == 2:
                    return {"passed": False, "failedCmd": "test", "failedSegment": "test", "results": [{"cmd": "test", "exitCode": 1, "passed": False, "elapsedSec": 0.01}], "errorTail": "test err"}
                return {"passed": True, "failedCmd": None, "failedSegment": "", "results": [{"cmd": "test", "exitCode": 0, "passed": True, "elapsedSec": 0.01}], "errorTail": ""}

            async def _agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role == "Wave Stage-1":
                    return {"status": "done", "summary": "did a", "blocker": "", "changed_files": ["src/a.py"]}
                if role == "Wave Stage-2":
                    return {"status": "done", "summary": "did b", "blocker": "", "changed_files": ["src/b.py"]}
                if role == "Fix Stage-1+Stage-2":
                    fix_n["n"] += 1
                    if fix_n["n"] == 1:
                        return {"status": "done", "summary": "fixed lint", "blocker": "", "changed_files": ["src/a.py"]}
                    return {"status": "done", "summary": "fixed test", "blocker": "", "changed_files": ["src/b.py"]}
                return "ok"

            with mock.patch.object(waves, "run_deterministic_gate", side_effect=_gate):
                rep, _ = _run_runner({"repo_root": str(repo), "max_retries": 1, "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True}, _agent)
            self.assertIsNone(rep["haltedReason"], rep)
            self.assertEqual(fix_n["n"], 2)
            briefings = rep["stageBriefings"]
            self.assertEqual(len(briefings), 2)
            self.assertIn("Retry fix: fixed lint", briefings[0]["nuances"])
            self.assertNotIn("fixed test", briefings[0]["nuances"])
            self.assertEqual(briefings[0]["changedFiles"], ["src/a.py"])
            self.assertIn("Retry fix: fixed test", briefings[1]["nuances"])
            self.assertNotIn("fixed lint", briefings[1]["nuances"])
            self.assertEqual(briefings[1]["changedFiles"], ["src/b.py"])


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
        gate_ret = src.index('return gate_res, fix_results, f"{label}_gate_failed"')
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

    def test_runner_handles_agent_crash_and_non_string_sync_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td)

            async def crashing_agent(*_a, **_k):
                raise RuntimeError("the agent ended without calling finish")

            rep_err, _ = _run_runner(
                {"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"], "run_final_sync": False},
                crashing_agent,
            )
            self.assertEqual(rep_err["haltedReason"], "Stage-1_failed")
            self.assertIn("ended without calling finish", rep_err["haltedDetail"])
            self.assertEqual(rep_err["completed"], [])

            async def non_dict_agent(*_a, **_k):
                return None

            rep_none, _ = _run_runner(
                {"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"], "run_final_sync": False},
                non_dict_agent,
            )
            self.assertEqual(rep_none["haltedReason"], "Stage-1_failed")
            self.assertIn("ended without calling finish", rep_none["haltedDetail"])

            async def ok_then_none_sync(_prompt, schema=None, role="", **_k):
                if role == "Final Sync Audit":
                    return None
                (repo / "src").mkdir(exist_ok=True)
                (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.ts"]}

            rep_sync, _ = _run_runner(
                {"repo_root": str(repo), "gate_full": ["python3 -c 'print(1)'"], "force_final_sync": True},
                ok_then_none_sync,
            )
            self.assertIsNone(rep_sync["haltedReason"], rep_sync)
            self.assertTrue(rep_sync["finalSyncRan"])
            self.assertEqual(rep_sync["finalSyncSummary"], "")

    def test_polyglot_gate_detection_and_root_manifests(self) -> None:
        cases = (
            ("Cargo.toml", "cargo", "cargo test"),
            ("Package.swift", "swift", "swift test"),
            ("mix.exs", "mix", "mix test"),
            ("pubspec.yaml", "dart", "dart test"),
            ("pom.xml", "mvn", "mvn test -q"),
        )
        for marker, exe, want in cases:
            with tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                (repo / marker).write_text("", encoding="utf-8")
                with mock.patch("shutil.which", side_effect=lambda n, e=exe: f"/usr/bin/{n}" if n == e else None):
                    info = waves.detect_gate_commands(repo)
                self.assertIn(want, info["full"], f"{marker}: {info}")
                self.assertEqual(waves.count_stage_files(f"Edit {marker} and src/main.rs"), ["src/main.rs"])

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "build.gradle.kts").write_text("", encoding="utf-8")
            (repo / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
            (repo / "Gemfile").write_text("", encoding="utf-8")
            (repo / "spec").mkdir()
            (repo / "App.csproj").write_text("<Project/>", encoding="utf-8")
            with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n in ("bundle", "dotnet") else None):
                info = waves.detect_gate_commands(repo)
            self.assertIn("./gradlew test", info["full"])
            self.assertIn("bundle exec rspec", info["full"])
            self.assertIn("dotnet test", info["full"])


if __name__ == "__main__":
    unittest.main()
