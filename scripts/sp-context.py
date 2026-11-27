#!/usr/bin/env python3
"""CLI: sp-context.py <repo_root> [--text TEXT | --file FILE] [--kw a,b,c] -> Context Pack (file:line pointers)."""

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
    ap.add_argument("--budget", type=int, default=3500)
    ns = ap.parse_args()
    text = ns.text
    if ns.file:
        text += "\n" + Path(ns.file).read_text(encoding="utf-8", errors="replace")
    kws = [k.strip() for k in ns.kw.split(",") if k.strip()]
    print(build_context_pack(Path(ns.repo_root).resolve(), text, kws, ns.budget))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
