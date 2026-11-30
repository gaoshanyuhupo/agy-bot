"""Pure-stdlib subprocess adapter for an external Egress Node Pool CLI.

Security invariants:
- Configured purely via `BROWSER_HUB_EGRESS_CLI` or `config.json["egress_pool_cli"]`.
- `shell=False` strictly with allowlist subprocess environment (`build_clean_subprocess_env()`).
- Cross-process `flock` (`~/.cache/browser-hub/.egress_draw.lock`, dir `0700`, file `0600`,
  `O_NOFOLLOW`) caps concurrent `egress_draw` execution across processes to `<= 1`.
- Output is recursively scrubbed with `redact_secrets_and_paths()` to guarantee zero secret leakage.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, Iterator

from ..config import BrowserHubConfig, build_clean_subprocess_env
from ..sanitizer import (
    assert_no_symlink_components,
    redact_secrets_and_paths,
    validate_country_code,
    validate_node_name,
    validate_profile_name,
)

_TIERS_RE = re.compile(r"\A\d+(?:,\d+)*\Z")


class EgressPoolError(RuntimeError):
    """Structured error returned by `EgressPoolAdapter`."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "EGRESS_POOL_ERROR",
        status_code: int = 500,
        available: bool = True,
    ) -> None:
        super().__init__(redact_secrets_and_paths(message))
        self.code = code
        self.status_code = status_code
        self.available = available


def _scrub_obj(val: Any) -> Any:
    if isinstance(val, str):
        return redact_secrets_and_paths(val)
    if isinstance(val, list):
        return [_scrub_obj(item) for item in val]
    if isinstance(val, dict):
        return {str(k): _scrub_obj(v) for k, v in val.items()}
    return val


def _validate_tiers_csv(raw: str | None, name: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if not _TIERS_RE.fullmatch(text):
        raise EgressPoolError(f"Invalid {name}: must be comma-separated digits (e.g. '1,2,3')", code="INVALID_ARGUMENT", status_code=400)
    return text


def _reject_leading_dash(val: str, name: str) -> str:
    clean = str(val or "").strip()
    if not clean or clean.startswith("-") or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise EgressPoolError(f"Invalid {name}", code="INVALID_ARGUMENT", status_code=400)
    return clean


class EgressPoolAdapter:
    """Subprocess adapter for a neutral egress pool CLI with cross-process draw lock."""

    def __init__(
        self,
        config: BrowserHubConfig,
        *,
        lock_dir: str | Path | None = None,
        cmd_timeout: float = 180.0,
    ) -> None:
        self.config = config
        self.lock_dir = (
            Path(os.path.expanduser(str(lock_dir)))
            if lock_dir is not None
            else (config.home_dir / ".cache" / "browser-hub")
        )
        self.cmd_timeout = float(cmd_timeout)

    def _resolve_cli(self) -> str | None:
        raw = self.config.egress_pool_cli
        if not raw:
            return None
        expanded = os.path.expanduser(raw)
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
        return None

    def is_available(self) -> bool:
        return self._resolve_cli() is not None

    def _unavailable_response(self) -> dict[str, Any]:
        return {
            "ok": False,
            "available": False,
            "error": "Egress pool CLI not configured (set BROWSER_HUB_EGRESS_CLI or config.json egress_pool_cli)",
        }

    @contextlib.contextmanager
    def _draw_lock(self) -> Iterator[None]:
        abs_dir = Path(os.path.abspath(str(self.lock_dir)))
        assert_no_symlink_components(abs_dir)
        if abs_dir.exists():
            st_dir = os.lstat(abs_dir)
            if not stat.S_ISDIR(st_dir.st_mode):
                raise PermissionError(f"Lock directory is not a regular directory: {abs_dir}")
            if stat.S_IMODE(st_dir.st_mode) & 0o077 != 0:
                os.chmod(abs_dir, 0o700)
        else:
            abs_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(abs_dir, 0o700)

        lock_path = abs_dir / ".egress_draw.lock"
        if os.path.islink(lock_path):
            raise PermissionError(f"Refusing symlink draw lock file: {lock_path}")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_path), flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _run_json(self, args: list[str], *, timeout: float | None = None) -> dict[str, Any]:
        cli = self._resolve_cli()
        if cli is None:
            return self._unavailable_response()
        env = build_clean_subprocess_env()
        try:
            proc = subprocess.run(
                [cli, *args],
                capture_output=True,
                text=True,
                timeout=timeout if timeout is not None else self.cmd_timeout,
                shell=False,
                env=env,
            )
        except subprocess.TimeoutExpired:
            raise EgressPoolError("Egress pool CLI command timed out", code="CLI_TIMEOUT", status_code=504) from None
        except OSError as exc:
            raise EgressPoolError(
                f"Failed to execute egress pool CLI: {redact_secrets_and_paths(str(exc))}",
                code="CLI_EXEC_FAILED",
                status_code=500,
            ) from None

        raw_out = (proc.stdout or "").strip()
        raw_err = (proc.stderr or "").strip()
        parsed: dict[str, Any] | None = None
        if raw_out:
            try:
                maybe = json.loads(raw_out)
                if isinstance(maybe, dict):
                    parsed = maybe
                elif isinstance(maybe, list):
                    parsed = {"items": maybe}
            except json.JSONDecodeError:
                parsed = None

        if proc.returncode != 0:
            err_msg = ""
            if isinstance(parsed, dict) and parsed.get("error"):
                err_msg = str(parsed["error"])
            else:
                err_msg = raw_err or raw_out or f"egress CLI exited with status {proc.returncode}"
            raise EgressPoolError(redact_secrets_and_paths(err_msg), code="CLI_FAILED", status_code=500)

        if parsed is None:
            raise EgressPoolError(
                f"Egress pool CLI did not return valid JSON: {redact_secrets_and_paths(raw_out[:200])}",
                code="BAD_JSON",
                status_code=502,
            )

        scrubbed = _scrub_obj(parsed)
        if "ok" not in scrubbed:
            scrubbed["ok"] = True
        scrubbed["available"] = True
        return scrubbed

    def egress_list(self, *, include_all: bool = False) -> dict[str, Any]:
        if not self.is_available():
            return self._unavailable_response()
        args = ["list", "--json"]
        if include_all:
            args.append("--all")
        res = self._run_json(args, timeout=45.0)
        res.setdefault("nodes", [])
        res.setdefault("remote_slots_max", None)
        res.setdefault("remote_slots_used", None)
        res.setdefault("remote_slots_remaining", None)
        return res

    def egress_draw(
        self,
        *,
        country: str = "US",
        want: int = 1,
        max_tries: int = 8,
        tiers: str = "1,2,3",
        min_mbps: float = 0.5,
        exclude_tiers: str = "12,13,14",
    ) -> dict[str, Any]:
        if not self.is_available():
            return self._unavailable_response()
        cc = validate_country_code(country)
        if isinstance(want, bool) or not isinstance(want, int) or not (1 <= want <= 5):
            raise EgressPoolError("want must be an integer in 1..5", code="INVALID_ARGUMENT", status_code=400)
        if isinstance(max_tries, bool) or not isinstance(max_tries, int) or not (1 <= max_tries <= 20):
            raise EgressPoolError("max_tries must be an integer in 1..20", code="INVALID_ARGUMENT", status_code=400)
        if isinstance(min_mbps, bool) or not isinstance(min_mbps, (int, float)) or not math.isfinite(float(min_mbps)) or float(min_mbps) < 0:
            raise EgressPoolError("min_mbps must be a non-negative finite number", code="INVALID_ARGUMENT", status_code=400)
        clean_tiers = _validate_tiers_csv(tiers, "tiers")
        clean_excl = _validate_tiers_csv(exclude_tiers, "exclude_tiers")

        args = [
            "draw",
            "--country",
            cc,
            "--want",
            str(want),
            "--max-tries",
            str(max_tries),
            "--min-mbps",
            str(float(min_mbps)),
            "--json",
        ]
        if clean_tiers:
            args += ["--tiers", clean_tiers]
        if clean_excl:
            args += ["--exclude-tiers", clean_excl]

        with self._draw_lock():
            return self._run_json(args, timeout=max(180.0, self.cmd_timeout))

    def egress_verify(
        self,
        names: list[str],
        *,
        country: str = "US",
        min_mbps: float = 0.5,
    ) -> dict[str, Any]:
        if not self.is_available():
            return self._unavailable_response()
        if not isinstance(names, list) or not names:
            raise EgressPoolError("names must be a non-empty list of node names", code="INVALID_ARGUMENT", status_code=400)
        clean_names = [validate_node_name(str(n)) for n in names]
        cc = validate_country_code(country)
        if isinstance(min_mbps, bool) or not isinstance(min_mbps, (int, float)) or not math.isfinite(float(min_mbps)) or float(min_mbps) < 0:
            raise EgressPoolError("min_mbps must be a non-negative finite number", code="INVALID_ARGUMENT", status_code=400)
        args = ["verify", *clean_names, "--country", cc, "--min-mbps", str(float(min_mbps)), "--json"]
        return self._run_json(args, timeout=120.0)

    def egress_attach(
        self,
        name: str,
        *,
        profile: str,
        engine: str = "chromium",
        via_local_bridge: bool = False,
        os_name: str | None = None,
        locale: str | None = None,
        tz: str | None = None,
        window: str | None = None,
        account: str | None = None,
        persistent: bool = False,
    ) -> dict[str, Any]:
        if not self.is_available():
            return self._unavailable_response()
        clean_name = validate_node_name(name)
        clean_profile = validate_profile_name(profile)
        if clean_profile == "default":
            raise EgressPoolError(
                "Refusing to attach egress node to pinned primary profile 'default'",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )
        eff_engine = str(engine or "chromium").strip().lower()
        if eff_engine == "external_chromium":
            eff_engine = "chromium"
        if eff_engine not in ("chromium", "camoufox"):
            raise EgressPoolError(f"Unsupported engine: {eff_engine!r}", code="INVALID_ARGUMENT", status_code=400)

        args = ["attach", clean_name, "--profile", clean_profile, "--engine", eff_engine, "--json"]
        if via_local_bridge:
            args.append("--via-local-bridge")
        if os_name:
            args += ["--os", _reject_leading_dash(os_name, "os")]
        if locale:
            args += ["--locale", _reject_leading_dash(locale, "locale")]
        if tz:
            args += ["--tz", _reject_leading_dash(tz, "tz")]
        if window:
            args += ["--window", _reject_leading_dash(window, "window")]
        if account:
            args += ["--account", _reject_leading_dash(account, "account")]
        if persistent:
            args.append("--persistent")
        return self._run_json(args, timeout=60.0)

    def egress_rm(self, names: list[str]) -> dict[str, Any]:
        if not self.is_available():
            return self._unavailable_response()
        if not isinstance(names, list) or not names:
            raise EgressPoolError("names must be a non-empty list of node names", code="INVALID_ARGUMENT", status_code=400)
        clean_names = [validate_node_name(str(n)) for n in names]
        return self._run_json(["rm", *clean_names, "--json"], timeout=45.0)

    def egress_prune(self, *, dry_run: bool = False) -> dict[str, Any]:
        if not self.is_available():
            return self._unavailable_response()
        args = ["prune", "--json"]
        if dry_run:
            args.append("--dry-run")
        return self._run_json(args, timeout=60.0)
