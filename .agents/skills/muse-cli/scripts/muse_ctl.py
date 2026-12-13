#!/usr/bin/env python3
"""Fixed-layout thin launcher for the `muse-cli` skill wrapper (`bridge/muse_ctl.py`).

Resolves `muse_ctl.py` strictly from known repository or deployed runtime locations
(never from caller-controlled environment variables or arbitrary `PYTHONPATH` roots).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any


def _resolve_impl_path() -> Path:
    script_path = Path(__file__).resolve()
    candidates = []
    # Repository layout: <repo>/.agents/skills/muse-cli/scripts/muse_ctl.py -> <repo>/bridge/muse_ctl.py
    if len(script_path.parents) > 4:
        candidates.append(script_path.parents[4] / "bridge" / "muse_ctl.py")
    # Deployed runtime layout: ~/agy-tg-bridge/muse_ctl.py
    candidates.append(Path.home() / "agy-tg-bridge" / "muse_ctl.py")

    for candidate in candidates:
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    tried = ", ".join(str(p) for p in candidates)
    raise FileNotFoundError(f"muse_ctl.py implementation not found at fixed paths: {tried}")


def _load_impl_module() -> Any:
    impl_path = _resolve_impl_path()
    impl_dir = str(impl_path.parent)
    if impl_dir not in sys.path:
        sys.path.insert(0, impl_dir)
    spec = importlib.util.spec_from_file_location("_agy_muse_ctl_impl", str(impl_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Failed to load module spec from {impl_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv: list[str] | None = None) -> int:
    mod = _load_impl_module()
    return int(mod.main(argv))


if __name__ == "__main__":
    raise SystemExit(main())
