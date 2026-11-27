#!/usr/bin/env python3
"""CLI: sp-repomap.py <repo_root> [--focus a,b] [--budget N] -> ranked Repo Map (language-agnostic)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _sp_repomap import build_repomap  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_root")
    ap.add_argument("--focus", default="", help="comma-separated repo-relative focus files")
    ap.add_argument("--budget", type=int, default=2500)
    ns = ap.parse_args()
    focus = [f.strip() for f in ns.focus.split(",") if f.strip()]
    print(build_repomap(Path(ns.repo_root).resolve(), focus, ns.budget))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
