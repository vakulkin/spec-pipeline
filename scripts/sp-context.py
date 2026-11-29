#!/usr/bin/env python3
"""CLI: sp-context.py <repo_root> [--text TEXT | --file FILE] [--kw a,b,c] [--focus f1,f2] [--no-git] -> Context Pack + Confidence."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _sp_context import build_context_pack  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_root")
    ap.add_argument("--text", default="")
    ap.add_argument("--file", default="")
    ap.add_argument("--kw", default="", help="comma-separated explicit keywords")
    ap.add_argument("--focus", default="", help="comma-separated files the user has open in the editor or attached (strongest signal)")
    ap.add_argument("--no-git", action="store_true", help="skip working-tree (git status) signals")
    ap.add_argument("--no-confidence", action="store_true", help="omit the Confidence line and ask-for-a-hint advice (scope-driven commands)")
    ap.add_argument("--budget", type=int, default=3500)
    ns = ap.parse_args()
    text = ns.text
    if ns.file:
        text += "\n" + Path(ns.file).read_text(encoding="utf-8", errors="replace")
    kws = [k.strip() for k in ns.kw.split(",") if k.strip()]
    focus = [f.strip() for f in ns.focus.split(",") if f.strip()]
    pack = build_context_pack(
        Path(ns.repo_root).resolve(), text, kws, ns.budget, focus_files=focus, git_signals=not ns.no_git, report_confidence=not ns.no_confidence
    )
    print(pack or ("## Context Pack" if ns.no_confidence else "## Context Pack\nConfidence: NONE. Ask the user for one hint (component, screen or file) instead of widening the search."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
