"""Pure-stdlib subprocess adapter for an external isolated Chromium CLI.

Security invariants:
- Configured purely via `BROWSER_HUB_EXTERNAL_CLI` or `config.json["external_chromium_cli"]`.
- `shell=False` strictly with allowlist subprocess environment (`build_clean_subprocess_env()`).
- Never exposes `run` or `cookies get`.
- True multi-profile parallelism via explicit `--profile <validated_name>`.
- Managed `live --watch` child process groups (`start_new_session=True`) with deterministic
  two-stage cleanup (`SIGTERM` -> up to 2.0s -> `SIGKILL` + `wait`) leaving 0 orphans.
"""

from __future__ import annotations

import atexit
import base64
import collections
import hashlib
import hmac
import json
import math
import os
import signal
import stat
import subprocess
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Callable

from ..config import BrowserHubConfig, VALID_NOTIFY_CHANNELS, build_clean_subprocess_env
from ..sanitizer import (
    DEFAULT_META_MAX_BYTES,
    DEFAULT_TEXT_MAX_BYTES,
    redact_secrets_and_paths,
    resolve_screenshot_path,
    sanitize_untrusted_text,
    validate_navigation_url,
    validate_owner_id,
    validate_profile_name,
    validate_proxy_args,
)


class ExternalChromiumError(RuntimeError):
    """Structured error returned by `ExternalChromiumAdapter`."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "EXTERNAL_CHROMIUM_ERROR",
        status_code: int = 500,
        available: bool = True,
        current_screen_state: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(redact_secrets_and_paths(message))
        self.code = code
        self.status_code = status_code
        self.available = available
        self.current_screen_state = current_screen_state
        self.data = dict(data or {})
        if current_screen_state is not None:
            self.data.setdefault("current_screen_state", current_screen_state)


def _validate_expected_screen_state(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ExternalChromiumError(
            "expected_screen_state must be a non-empty string",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if not raw or not raw.strip() or raw != raw.strip():
        raise ExternalChromiumError(
            "expected_screen_state must be a non-empty trimmed string",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if len(raw.encode("utf-8", errors="replace")) >= 512:
        raise ExternalChromiumError(
            "expected_screen_state exceeds maximum length (512 bytes)",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ExternalChromiumError(
            "expected_screen_state must not contain control characters",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if "../" in raw or "..\\" in raw:
        raise ExternalChromiumError(
            "expected_screen_state must not contain path traversal sequences",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    return raw


_SENSITIVE_PATH_KEYS: frozenset[str] = frozenset(
    {
        "profile_dir",
        "user_data_dir",
        "lock_path",
        "lock_file",
        "profiles_file",
        "profiles_data_dir",
        "screenshot_dir",
        "local_token_file",
        "token_file",
    }
)


def _scrub_outbound(val: Any, *, preserve_top_keys: frozenset[str] = frozenset()) -> Any:
    if isinstance(val, str):
        return redact_secrets_and_paths(val)
    if isinstance(val, list):
        return [_scrub_outbound(item) for item in val]
    if isinstance(val, dict):
        cleaned: dict[str, Any] = {}
        for raw_k, raw_v in val.items():
            key = str(raw_k)
            if key in preserve_top_keys:
                cleaned[key] = raw_v
                continue
            if key.strip().lower() in _SENSITIVE_PATH_KEYS:
                continue
            cleaned[key] = _scrub_outbound(raw_v)
        return cleaned
    return val


def _has_valid_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
        return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_size > 0
    except OSError:
        return False


def _start_pipe_drainer(stream: Any, tail: collections.deque[str]) -> threading.Thread:
    def _drain() -> None:
        try:
            for line in iter(stream.readline, ""):
                cleaned = line.rstrip("\r\n")
                if len(cleaned) > 512:
                    cleaned = cleaned[:512] + "..."
                tail.append(cleaned)
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t = threading.Thread(target=_drain, name="bh-live-drain", daemon=True)
    t.start()
    return t


def _reject_leading_dash(val: str, name: str) -> str:
    clean = str(val or "").strip()
    if not clean or clean.startswith("-"):
        raise ExternalChromiumError(
            f"Invalid {name}: must be non-empty and must not start with '-'",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise ExternalChromiumError(
            f"Invalid {name}: control characters forbidden",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    return clean


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_process_group(proc: subprocess.Popen[Any], pgid: int, *, grace_sec: float = 2.0) -> None:
    """Two-stage process-group cleanup: SIGTERM -> wait up to `grace_sec` -> SIGKILL + reap."""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.monotonic() + max(0.05, float(grace_sec))
    while time.monotonic() < deadline:
        proc.poll()
        if proc.returncode is not None and not _pgid_alive(pgid):
            break
        time.sleep(0.05)

    proc.poll()
    if proc.returncode is None or _pgid_alive(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except OSError:
                pass

    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass

    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _atexit_close_adapter(ref: "weakref.ref[ExternalChromiumAdapter]") -> None:
    inst = ref()
    if inst is not None:
        try:
            inst.close_all()
        except Exception:
            pass


class ExternalChromiumAdapter:
    """Isolated multi-profile external Chromium CLI adapter."""

    def __init__(
        self,
        config: BrowserHubConfig,
        *,
        cmd_timeout: float = 90.0,
        attach_timeout: float = 20.0,
        attach_poll_interval: float = 0.2,
        shutdown_grace_sec: float = 2.0,
    ) -> None:
        self.config = config
        self.cmd_timeout = float(cmd_timeout)
        self.attach_timeout = float(attach_timeout)
        self.attach_poll_interval = max(0.02, float(attach_poll_interval))
        self.shutdown_grace_sec = max(0.05, float(shutdown_grace_sec))
        self._live_lock = threading.Lock()
        self._managed_live: dict[str, tuple[subprocess.Popen[str], int, collections.deque[str]]] = {}
        self._screen_lock = threading.Lock()
        self._screen_state: dict[str, dict[str, Any]] = {}
        atexit.register(_atexit_close_adapter, weakref.ref(self))

    def _get_screen_entry_locked(self, prof: str) -> dict[str, Any]:
        entry = self._screen_state.get(prof)
        if entry is None:
            entry = {
                "session_gen": 0,
                "active_tab_index": 0,
                "tab_rev": 0,
                "nav_rev": 0,
                "dom_rev": 0,
                "action_rev": 0,
                "url_digest": "",
                "dom_digest": "",
                "tabs_digest": "",
                "running": False,
                "cdp_port": None,
            }
            self._screen_state[prof] = entry
        return entry

    def _format_screen_token_locked(self, prof: str) -> str:
        entry = self._get_screen_entry_locked(prof)
        body = {
            "eng": "chromium",
            "sg": int(entry["session_gen"]),
            "ti": int(entry["active_tab_index"]),
            "tr": int(entry["tab_rev"]),
            "nr": int(entry["nav_rev"]),
            "dr": int(entry["dom_rev"]),
            "ar": int(entry["action_rev"]),
            "ud": str(entry["url_digest"]),
            "dd": str(entry["dom_digest"]),
            "td": str(entry["tabs_digest"]),
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return "ss1_" + hashlib.sha256(canonical).hexdigest()[:32]

    def _screen_token(self, prof: str) -> str:
        with self._screen_lock:
            return self._format_screen_token_locked(prof)

    def _assert_screen_state_fresh(self, prof: str, expected_screen_state: str | None) -> None:
        if expected_screen_state is None:
            return
        clean_expected = _validate_expected_screen_state(expected_screen_state)
        cur_tok = self._screen_token(prof)
        if not hmac.compare_digest(clean_expected, cur_tok):
            raise ExternalChromiumError(
                "Screen state token is stale; refresh status/snapshot/screenshot before retrying action",
                code="SCREEN_STATE_STALE",
                status_code=409,
                current_screen_state=cur_tok,
            )

    def _bump_action_screen_state(self, prof: str) -> str:
        with self._screen_lock:
            entry = self._get_screen_entry_locked(prof)
            entry["action_rev"] = int(entry["action_rev"]) + 1
            return self._format_screen_token_locked(prof)

    def _resolve_cli(self) -> str | None:
        raw = self.config.external_chromium_cli
        if not raw:
            return None
        expanded = os.path.expanduser(raw)
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
        return None

    def is_available(self) -> bool:
        return self._resolve_cli() is not None

    def _require_cli(self) -> str:
        cli = self._resolve_cli()
        if cli is None:
            raise ExternalChromiumError(
                "External Chromium CLI is not configured or not executable (set BROWSER_HUB_EXTERNAL_CLI or config.json external_chromium_cli)",
                code="CLI_UNAVAILABLE",
                status_code=503,
                available=False,
            )
        return cli

    def _resolve_profile(self, profile: str | None) -> str:
        if profile is not None and str(profile).strip():
            return validate_profile_name(str(profile).strip())
        if self.config.default_profile:
            return self.config.default_profile
        raise ExternalChromiumError(
            "Explicit profile is required for external Chromium (refusing silent fallback to pinned 'default' profile)",
            code="PROFILE_REQUIRED",
            status_code=400,
        )

    def _run_cli(self, args: list[str], *, timeout: float | None = None) -> tuple[int, str, str]:
        cli = self._require_cli()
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
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        except subprocess.TimeoutExpired:
            raise ExternalChromiumError(
                "External Chromium CLI command timed out",
                code="CLI_TIMEOUT",
                status_code=504,
            ) from None
        except OSError as exc:
            raise ExternalChromiumError(
                f"Failed to execute external Chromium CLI: {redact_secrets_and_paths(str(exc))}",
                code="CLI_EXEC_FAILED",
                status_code=500,
            ) from None

    def _run_cli_checked(self, args: list[str], *, timeout: float | None = None) -> str:
        rc, out, err = self._run_cli(args, timeout=timeout)
        if rc != 0:
            detail = (err or out or f"exit code {rc}").strip()
            raise ExternalChromiumError(
                redact_secrets_and_paths(detail),
                code="CLI_FAILED",
                status_code=500,
            )
        return out

    def status(self, *, profile: str | None = None) -> dict[str, Any]:
        if not self.is_available():
            return {
                "ok": False,
                "available": False,
                "engine": "chromium",
                "error": "External Chromium CLI not configured (set BROWSER_HUB_EXTERNAL_CLI or config.json external_chromium_cli)",
            }
        prof = self._resolve_profile(profile)
        rc, out, err = self._run_cli(["--profile", prof, "status", "--json"], timeout=20.0)
        if rc != 0:
            raise ExternalChromiumError(
                redact_secrets_and_paths((err or out or f"status failed (exit {rc})").strip()),
                code="STATUS_FAILED",
                status_code=500,
            )
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError as exc:
            raise ExternalChromiumError(f"Invalid JSON from external CLI status: {exc}", code="BAD_JSON") from None
        if not isinstance(parsed, dict):
            raise ExternalChromiumError("External CLI status must return a JSON object", code="BAD_JSON")
        running = bool(parsed.get("running", False))
        cdp_port = parsed.get("cdp_port")
        with self._screen_lock:
            entry = self._get_screen_entry_locked(prof)
            if running != entry["running"] or cdp_port != entry["cdp_port"]:
                entry["session_gen"] = int(entry["session_gen"]) + 1
                entry["running"] = running
                entry["cdp_port"] = cdp_port
            tok = self._format_screen_token_locked(prof)
        safe_payload = _scrub_outbound(
            {
                "ok": True,
                "available": True,
                "engine": "chromium",
                "profile": parsed.get("profile", prof),
                "pinned": bool(parsed.get("pinned", prof == "default")),
                "running": running,
                "cdp_port": cdp_port,
                "cdp_bound": bool(parsed.get("cdp_bound", False)),
                "live_active": bool(parsed.get("live_active", False)),
                "proxy_summary": redact_secrets_and_paths(str(parsed.get("proxy_summary") or "direct")),
                "account": parsed.get("account"),
                "screen_state_token": tok,
            }
        )
        return safe_payload

    def set_input_files(self, files: list[str], **options: Any) -> dict[str, Any]:
        return self.upload(files, **options)

    def upload(
        self, files: list[str], *, session_gen: int, selector: str | None = None,
        chooser_id: str | None = None, trigger_selector: str | None = None,
        profile: str | None = None, timeout_ms: int = 10000, owner_id: str | None = None,
        bot: str | None = None, user_id: int | None = None, source: str | None = None,
    ) -> dict[str, Any]:
        """Queue upload on the authenticated existing sync producer, never the CLI."""
        from ..upload_policy import require_local_hub, scrub_upload_result, validate_upload_payload
        from .camoufox import CamoufoxAdapter, CamoufoxError

        require_local_hub(self.config.hub_url)
        payload: dict[str, Any] = {
            "files": files, "session_gen": session_gen, "engine": "external_chromium",
            "profile": self._resolve_profile(profile), "timeout_ms": timeout_ms,
            "owner_id": self.config.owner_id if owner_id is None else owner_id,
        }
        for key, value in (("selector", selector), ("chooser_id", chooser_id),
                           ("trigger_selector", trigger_selector), ("bot", bot),
                           ("user_id", user_id), ("source", source)):
            if value is not None:
                payload[key] = value
        payload = validate_upload_payload(payload)
        try:
            result = CamoufoxAdapter(self.config).set_input_files(
                payload.pop("files"), **payload
            )
        except CamoufoxError as exc:
            # Driver responses are untrusted, and may echo basenames as well as paths.
            raise ExternalChromiumError(
                "External browser upload failed", code=exc.code, status_code=exc.status_code
            ) from None
        return scrub_upload_result(result)

    def start(
        self,
        *,
        profile: str | None = None,
        url: str | None = None,
        restart: bool = False,
        proxy: str | None = None,
        proxy_bao: str | None = None,
        confirm_override: bool = False,
    ) -> dict[str, Any]:
        if not self.is_available():
            return {
                "ok": False,
                "available": False,
                "engine": "chromium",
                "error": "External Chromium CLI not configured (set BROWSER_HUB_EXTERNAL_CLI or config.json external_chromium_cli)",
            }
        if not isinstance(restart, bool):
            raise ExternalChromiumError("restart must be a boolean", code="INVALID_ARGUMENT", status_code=400)
        prof = self._resolve_profile(profile)
        clean_url = validate_navigation_url(url) if (url is not None and str(url).strip()) else None
        clean_proxy, clean_bao = validate_proxy_args(proxy, proxy_bao)
        if prof == "default" and (clean_proxy or clean_bao or confirm_override):
            raise ExternalChromiumError(
                "Refusing proxy or override options on pinned 'default' profile",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )
        if clean_proxy or clean_bao:
            raise ExternalChromiumError(
                "Configure proxies via browser_profile_create rather than start",
                code="INVALID_ARGUMENT",
                status_code=400,
            )

        cur_st = self.status(profile=prof)
        if cur_st.get("running"):
            if not restart:
                res = dict(cur_st)
                res["reused"] = True
                if clean_url:
                    nav = self.open(clean_url, profile=prof)
                    res["url"] = nav.get("url", "")
                    res["title"] = nav.get("title", "")
                return res
            self.stop(profile=prof)

        self._run_cli_checked(["--profile", prof, "start"], timeout=60.0)
        final_st = self.status(profile=prof)
        if clean_url:
            nav = self.open(clean_url, profile=prof)
            final_st["url"] = nav.get("url", "")
            final_st["title"] = nav.get("title", "")
        return final_st

    def stop(self, *, profile: str | None = None) -> dict[str, Any]:
        if not self.is_available():
            return {
                "ok": False,
                "available": False,
                "engine": "chromium",
                "error": "External Chromium CLI not configured (set BROWSER_HUB_EXTERNAL_CLI or config.json external_chromium_cli)",
            }
        prof = self._resolve_profile(profile)
        self.close_live(prof)
        self._run_cli_checked(["--profile", prof, "stop"], timeout=30.0)
        with self._screen_lock:
            entry = self._get_screen_entry_locked(prof)
            entry["session_gen"] = int(entry["session_gen"]) + 1
            entry["running"] = False
            tok = self._format_screen_token_locked(prof)
        return {
            "ok": True,
            "available": True,
            "engine": "chromium",
            "profile": prof,
            "running": False,
            "screen_state_token": tok,
        }

    def open(self, url: str, *, profile: str | None = None) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        clean_url = validate_navigation_url(url)
        self._run_cli_checked(["--profile", prof, "cmd", "open", clean_url])
        title_rc, title_out, _ = self._run_cli(["--profile", prof, "cmd", "get", "title"], timeout=15.0)
        url_rc, url_out, _ = self._run_cli(["--profile", prof, "cmd", "get", "url"], timeout=15.0)
        observed_url = url_out.strip() if url_rc == 0 and url_out.strip() else clean_url
        with self._screen_lock:
            entry = self._get_screen_entry_locked(prof)
            entry["nav_rev"] = int(entry["nav_rev"]) + 1
            entry["url_digest"] = hashlib.sha256(observed_url.encode("utf-8", errors="replace")).hexdigest()
            entry["dom_digest"] = ""
            tok = self._format_screen_token_locked(prof)
        return {
            "ok": True,
            "engine": "chromium",
            "profile": prof,
            "url": sanitize_untrusted_text(
                observed_url,
                max_bytes=DEFAULT_META_MAX_BYTES,
                wrap=True,
            ),
            "title": sanitize_untrusted_text(
                title_out.strip() if title_rc == 0 else "",
                max_bytes=DEFAULT_META_MAX_BYTES,
                wrap=True,
            ),
            "screen_state_token": tok,
        }

    def snapshot(
        self,
        *,
        profile: str | None = None,
        max_bytes: int = DEFAULT_TEXT_MAX_BYTES,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ExternalChromiumError("max_bytes must be a positive integer", code="INVALID_ARGUMENT", status_code=400)
        budget = min(max_bytes, DEFAULT_TEXT_MAX_BYTES)
        out = self._run_cli_checked(["--profile", prof, "cmd", "snapshot"])
        title_rc, title_out, _ = self._run_cli(["--profile", prof, "cmd", "get", "title"], timeout=15.0)
        url_rc, url_out, _ = self._run_cli(["--profile", prof, "cmd", "get", "url"], timeout=15.0)
        observed_url = url_out.strip() if url_rc == 0 else ""
        dom_digest = hashlib.sha256(str(out).encode("utf-8", errors="replace")).hexdigest()[:16]
        with self._screen_lock:
            entry = self._get_screen_entry_locked(prof)
            if observed_url:
                u_digest = hashlib.sha256(observed_url.encode("utf-8", errors="replace")).hexdigest()
                if u_digest != entry["url_digest"]:
                    entry["url_digest"] = u_digest
                    entry["nav_rev"] = int(entry["nav_rev"]) + 1
            if dom_digest != entry["dom_digest"]:
                entry["dom_digest"] = dom_digest
                entry["dom_rev"] = int(entry["dom_rev"]) + 1
            tok = self._format_screen_token_locked(prof)
        return {
            "ok": True,
            "engine": "chromium",
            "profile": prof,
            "url": sanitize_untrusted_text(observed_url, max_bytes=DEFAULT_META_MAX_BYTES, wrap=True),
            "title": sanitize_untrusted_text(title_out.strip() if title_rc == 0 else "", max_bytes=DEFAULT_META_MAX_BYTES, wrap=True),
            "content": sanitize_untrusted_text(out, max_bytes=budget, wrap=True),
            "screen_state_token": tok,
        }

    def screenshot(
        self,
        *,
        profile: str | None = None,
        filename: str | None = None,
        full_page: bool = False,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        target = resolve_screenshot_path(self.config.screenshot_dir, filename)
        # Clear any pre-existing regular file so fallback checks reflect fresh output only.
        try:
            if target.exists() and not target.is_symlink():
                target.unlink()
        except OSError:
            pass

        # Step 1: direct `cmd screenshot <target>` (non-fatal if CLI is containerized)
        cmd1 = ["--profile", prof, "cmd", "screenshot", str(target)]
        if full_page:
            cmd1.append("--full")
        rc1, out1, err1 = self._run_cli(cmd1)

        rc2, out2, err2 = -1, "", ""
        if not (rc1 == 0 and _has_valid_regular_file(target)):
            # Step 2: top-level `screenshot <target>` subcommand (containerized CLI with docker cp)
            cmd2 = ["--profile", prof, "screenshot", str(target)]
            if full_page:
                cmd2.append("--full")
            rc2, out2, err2 = self._run_cli(cmd2)

        rc3, out3, err3 = -1, "", ""
        if not _has_valid_regular_file(target):
            # Step 3: base64 fallback written safely with O_NOFOLLOW + 0600
            cmd3 = ["--profile", prof, "cmd", "screenshot", "--base64"]
            if full_page:
                cmd3.append("--full")
            rc3, out3, err3 = self._run_cli(cmd3, timeout=30.0)
            candidate_txt = (out3 if rc3 == 0 and out3.strip() else (out1 if rc1 == 0 and out1.strip() else "")).strip()
            raw_b64 = ""
            if candidate_txt.startswith("{"):
                try:
                    parsed = json.loads(candidate_txt)
                    if isinstance(parsed, dict):
                        raw_b64 = str(parsed.get("base64") or parsed.get("data") or "").strip()
                except json.JSONDecodeError:
                    raw_b64 = ""
            else:
                raw_b64 = candidate_txt
            if raw_b64:
                if "," in raw_b64 and raw_b64.startswith("data:"):
                    raw_b64 = raw_b64.split(",", 1)[1]
                try:
                    img_bytes = base64.b64decode(raw_b64, validate=True)
                except Exception:
                    img_bytes = b""
                if img_bytes:
                    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(str(target), flags, 0o600)
                    try:
                        os.fchmod(fd, 0o600)
                        os.write(fd, img_bytes)
                    finally:
                        os.close(fd)

        if not _has_valid_regular_file(target):
            detail = next(
                (
                    msg.strip()
                    for msg in (err2, err3, err1, out2, out3, out1)
                    if isinstance(msg, str) and msg.strip()
                ),
                f"exit codes ({rc1}, {rc2}, {rc3})",
            )
            raise ExternalChromiumError(
                f"Failed to capture screenshot: {redact_secrets_and_paths(detail)}",
                code="SCREENSHOT_FAILED",
                status_code=500,
            )

        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        size_bytes = target.stat().st_size
        return _scrub_outbound(
            {
                "ok": True,
                "engine": "chromium",
                "profile": prof,
                "filename": target.name,
                "path": str(target),
                "size_bytes": size_bytes,
                "screen_state_token": self._screen_token(prof),
            },
            preserve_top_keys=frozenset({"path"}),
        )

    def click(
        self,
        target: str,
        *,
        profile: str | None = None,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        self._assert_screen_state_fresh(prof, expected_screen_state)
        clean_target = _reject_leading_dash(target, "target")
        self._run_cli_checked(["--profile", prof, "cmd", "click", clean_target])
        tok = self._bump_action_screen_state(prof)
        return {"ok": True, "engine": "chromium", "profile": prof, "screen_state_token": tok}

    def type_text(
        self,
        text: str,
        *,
        profile: str | None = None,
        selector: str | None = None,
        submit: bool = False,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        self._assert_screen_state_fresh(prof, expected_screen_state)
        if not isinstance(text, str):
            raise ExternalChromiumError("text must be a string", code="INVALID_ARGUMENT", status_code=400)
        if selector is not None and str(selector).strip():
            clean_sel = _reject_leading_dash(selector, "selector")
            self._run_cli_checked(["--profile", prof, "cmd", "fill", clean_sel, text])
        else:
            self._run_cli_checked(["--profile", prof, "cmd", "keyboard", "type", text])
        if submit:
            self._run_cli_checked(["--profile", prof, "cmd", "press", "Enter"])
        tok = self._bump_action_screen_state(prof)
        return _scrub_outbound({"ok": True, "engine": "chromium", "profile": prof, "screen_state_token": tok})

    def press(
        self,
        key: str,
        *,
        profile: str | None = None,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        self._assert_screen_state_fresh(prof, expected_screen_state)
        clean_key = _reject_leading_dash(key, "key")
        self._run_cli_checked(["--profile", prof, "cmd", "press", clean_key])
        tok = self._bump_action_screen_state(prof)
        return {"ok": True, "engine": "chromium", "profile": prof, "key": clean_key, "screen_state_token": tok}

    def scroll(
        self,
        *,
        profile: str | None = None,
        dx: float = 0,
        dy: float = 400,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        self._assert_screen_state_fresh(prof, expected_screen_state)
        if (
            isinstance(dx, bool)
            or isinstance(dy, bool)
            or not isinstance(dx, (int, float))
            or not isinstance(dy, (int, float))
            or not (math.isfinite(float(dx)) and math.isfinite(float(dy)))
        ):
            raise ExternalChromiumError("dx and dy must be finite numbers", code="INVALID_ARGUMENT", status_code=400)
        direction = "down" if dy >= 0 else "up"
        amount = str(int(abs(dy)))
        self._run_cli_checked(["--profile", prof, "cmd", "scroll", direction, amount])
        tok = self._bump_action_screen_state(prof)
        return {
            "ok": True,
            "engine": "chromium",
            "profile": prof,
            "dx": float(dx),
            "dy": float(dy),
            "screen_state_token": tok,
        }

    def tabs(
        self,
        *,
        profile: str | None = None,
        action: str = "list",
        tab_index: int | None = None,
        url: str | None = None,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        act = str(action or "list").strip().lower()
        if act == "list":
            out = self._run_cli_checked(["--profile", prof, "cmd", "tab"])
            tabs_digest = hashlib.sha256(str(out).encode("utf-8", errors="replace")).hexdigest()[:16]
            with self._screen_lock:
                entry = self._get_screen_entry_locked(prof)
                if tabs_digest != entry["tabs_digest"]:
                    entry["tabs_digest"] = tabs_digest
                    entry["tab_rev"] = int(entry["tab_rev"]) + 1
                tok = self._format_screen_token_locked(prof)
            return {
                "ok": True,
                "engine": "chromium",
                "profile": prof,
                "tabs_text": sanitize_untrusted_text(out, max_bytes=DEFAULT_META_MAX_BYTES * 4, wrap=True),
                "screen_state_token": tok,
            }
        if act == "new":
            args = ["--profile", prof, "cmd", "tab", "new"]
            if url is not None and str(url).strip():
                args.append(validate_navigation_url(url))
            self._run_cli_checked(args)
            with self._screen_lock:
                entry = self._get_screen_entry_locked(prof)
                entry["tab_rev"] = int(entry["tab_rev"]) + 1
                tok = self._format_screen_token_locked(prof)
            return {"ok": True, "engine": "chromium", "profile": prof, "action": "new", "screen_state_token": tok}
        if act == "switch":
            if isinstance(tab_index, bool) or not isinstance(tab_index, int) or tab_index < 0:
                raise ExternalChromiumError("tab_index must be a non-negative integer", code="INVALID_ARGUMENT", status_code=400)
            self._run_cli_checked(["--profile", prof, "cmd", "tab", str(tab_index)])
            with self._screen_lock:
                entry = self._get_screen_entry_locked(prof)
                entry["active_tab_index"] = tab_index
                entry["tab_rev"] = int(entry["tab_rev"]) + 1
                tok = self._format_screen_token_locked(prof)
            return {
                "ok": True,
                "engine": "chromium",
                "profile": prof,
                "action": "switch",
                "tab_index": tab_index,
                "screen_state_token": tok,
            }
        if act == "close":
            args = ["--profile", prof, "cmd", "tab", "close"]
            if tab_index is not None:
                if isinstance(tab_index, bool) or not isinstance(tab_index, int) or tab_index < 0:
                    raise ExternalChromiumError("tab_index must be a non-negative integer", code="INVALID_ARGUMENT", status_code=400)
                args.append(str(tab_index))
            self._run_cli_checked(args)
            with self._screen_lock:
                entry = self._get_screen_entry_locked(prof)
                entry["tab_rev"] = int(entry["tab_rev"]) + 1
                tok = self._format_screen_token_locked(prof)
            return {"ok": True, "engine": "chromium", "profile": prof, "action": "close", "screen_state_token": tok}
        raise ExternalChromiumError(f"Unsupported tabs action: {act!r}", code="INVALID_ARGUMENT", status_code=400)

    def profile_list(self) -> dict[str, Any]:
        if not self.is_available():
            return {
                "ok": False,
                "available": False,
                "engine": "chromium",
                "profiles": [],
                "error": "External Chromium CLI not configured (set BROWSER_HUB_EXTERNAL_CLI or config.json external_chromium_cli)",
            }
        out = self._run_cli_checked(["profile", "list", "--json"], timeout=20.0)
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError as exc:
            raise ExternalChromiumError(f"Invalid JSON from external profile list: {exc}", code="BAD_JSON") from None
        profiles = parsed.get("profiles") if isinstance(parsed, dict) else parsed
        return _scrub_outbound(
            {
                "ok": True,
                "available": True,
                "engine": "chromium",
                "profiles": profiles if isinstance(profiles, list) else [],
            }
        )

    def profile_create(
        self,
        name: str,
        *,
        proxy: str | None = None,
        proxy_bao: str | None = None,
        tz: str | None = None,
        lang: str | None = None,
        window: str | None = None,
        user_agent: str | None = None,
        account: str | None = None,
        proxy_bypass: str | None = None,
        overwrite: bool = False,
        confirm_google_profile_change: bool | None = None,
    ) -> dict[str, Any]:
        clean_name = validate_profile_name(name)
        if clean_name == "default":
            raise ExternalChromiumError(
                "Refusing to create or overwrite pinned primary profile 'default'",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )
        if not isinstance(overwrite, bool):
            raise ExternalChromiumError("overwrite must be a strict boolean", code="INVALID_ARGUMENT", status_code=400)
        if confirm_google_profile_change is not None and not isinstance(confirm_google_profile_change, bool):
            raise ExternalChromiumError(
                "confirm_google_profile_change must be a strict boolean",
                code="INVALID_ARGUMENT",
                status_code=400,
            )

        clean_proxy, clean_bao = validate_proxy_args(proxy, proxy_bao)
        clean_account = str(account).strip() if isinstance(account, str) and account.strip() else None

        if overwrite:
            existing_account = False
            try:
                lst = self.profile_list()
                for item in lst.get("profiles") or []:
                    if isinstance(item, dict) and item.get("name") == clean_name and item.get("account"):
                        existing_account = True
                        break
            except ExternalChromiumError:
                pass
            if (existing_account or bool(clean_account)) and confirm_google_profile_change is not True:
                raise ExternalChromiumError(
                    "Overwriting an account-bound external Chromium profile requires strict confirm_google_profile_change=True",
                    code="CONFIRM_REQUIRED",
                    status_code=400,
                )

        args: list[str] = ["profile", "create", clean_name]
        if clean_proxy:
            args += ["--proxy", clean_proxy]
        if clean_bao:
            args += ["--proxy-bao", clean_bao]
        if tz:
            args += ["--tz", _reject_leading_dash(tz, "tz")]
        if lang:
            args += ["--lang", _reject_leading_dash(lang, "lang")]
        if window:
            args += ["--window", _reject_leading_dash(window, "window")]
        if user_agent:
            args += ["--user-agent", _reject_leading_dash(user_agent, "user_agent")]
        if clean_account:
            args += ["--account", _reject_leading_dash(clean_account, "account")]
        if proxy_bypass:
            args += ["--proxy-bypass", _reject_leading_dash(proxy_bypass, "proxy_bypass")]
        if overwrite:
            args.append("--overwrite")

        self._run_cli_checked(args, timeout=30.0)
        return {"ok": True, "engine": "chromium", "profile": clean_name}

    def profile_delete(self, name: str, *, purge_data: bool = False) -> dict[str, Any]:
        clean_name = validate_profile_name(name)
        if clean_name == "default":
            raise ExternalChromiumError(
                "Refusing to delete pinned primary profile 'default'",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )
        self.close_live(clean_name)
        args = ["profile", "delete", clean_name]
        if purge_data:
            args.append("--purge-data")
        self._run_cli_checked(args, timeout=30.0)
        return {"ok": True, "engine": "chromium", "profile": clean_name, "deleted": True}

    def spawn_live_watch(
        self,
        profile: str,
        *,
        owner_id: str | None = None,
        notify_channel: str | None = None,
    ) -> tuple[subprocess.Popen[str], int]:
        """Spawn a managed `live --watch` child process in its own process group (`start_new_session=True`)."""
        cli = self._require_cli()
        prof = validate_profile_name(profile)
        eff_owner_id = validate_owner_id(owner_id or self.config.owner_id)
        eff_channel = (notify_channel or self.config.notify_channel).strip().lower()
        if eff_channel not in VALID_NOTIFY_CHANNELS:
            raise ExternalChromiumError(f"Invalid notify_channel: {eff_channel!r}", code="INVALID_ARGUMENT", status_code=400)

        with self._live_lock:
            existing = self._managed_live.get(prof)
            if existing is not None:
                old_proc, old_pgid, _old_tail = existing
                if old_proc.poll() is None and _pgid_alive(old_pgid):
                    return old_proc, old_pgid
                _terminate_process_group(old_proc, old_pgid, grace_sec=self.shutdown_grace_sec)
                self._managed_live.pop(prof, None)

            cmd = [
                cli,
                "--profile",
                prof,
                "live",
                "--watch",
                "--owner-kind",
                "external_harness",
                "--owner-id",
                eff_owner_id,
                "--notify-channel",
                eff_channel,
                "--json",
            ]
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                shell=False,
                env=build_clean_subprocess_env(),
                start_new_session=True,
            )
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                pgid = proc.pid
            tail: collections.deque[str] = collections.deque(maxlen=40)
            if proc.stdout is not None:
                _start_pipe_drainer(proc.stdout, tail)
            self._managed_live[prof] = (proc, pgid, tail)
            return proc, pgid

    def wait_human(
        self,
        *,
        profile: str | None = None,
        hub_status_fn: Callable[[], dict[str, Any]],
        hub_wait_human_fn: Callable[..., dict[str, Any]],
        reason: str = "",
        timeout_sec: float = 120.0,
        owner_id: str | None = None,
        notify_channel: str | None = None,
    ) -> dict[str, Any]:
        prof = self._resolve_profile(profile)
        st = self.status(profile=prof)
        if not st.get("running"):
            self.start(profile=prof)

        proc, _pgid = self.spawn_live_watch(prof, owner_id=owner_id, notify_channel=notify_channel)

        deadline = time.monotonic() + self.attach_timeout
        attached = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                # Allow pipe drainer a brief tick to capture final exit diagnostics
                time.sleep(0.05)
                with self._live_lock:
                    entry = self._managed_live.get(prof)
                    tail_lines = list(entry[2]) if entry is not None else []
                err_txt = "\n".join(tail_lines).strip()
                self.close_live(prof)
                raise ExternalChromiumError(
                    f"External Chromium live bridge exited before attaching: {redact_secrets_and_paths(err_txt or str(proc.returncode))}",
                    code="LIVE_ATTACH_FAILED",
                    status_code=502,
                )
            try:
                hub_st = hub_status_fn()
            except Exception:
                hub_st = {}
            if (
                hub_st.get("running")
                and str(hub_st.get("engine_mode") or "") == "sync_external"
                and (hub_st.get("profile") == prof or not hub_st.get("profile"))
            ):
                attached = True
                break
            time.sleep(self.attach_poll_interval)

        if not attached:
            self.close_live(prof)
            raise ExternalChromiumError(
                f"Timed out waiting for external Chromium profile {prof!r} to attach to Live Browser Hub",
                code="LIVE_ATTACH_TIMEOUT",
                status_code=504,
            )

        res = hub_wait_human_fn(
            reason=reason,
            timeout_sec=timeout_sec,
            owner_id=owner_id,
            notify_channel=notify_channel,
        )
        res = dict(res)
        res["engine"] = "chromium"
        res["profile"] = prof
        return _scrub_outbound(res)

    def active_live_pgids(self) -> dict[str, int]:
        with self._live_lock:
            return {k: v[1] for k, v in self._managed_live.items()}

    def close_live(self, profile: str, *, grace_sec: float | None = None) -> bool:
        with self._live_lock:
            entry = self._managed_live.pop(profile, None)
        if entry is None:
            return False
        proc, pgid, _tail = entry
        _terminate_process_group(
            proc,
            pgid,
            grace_sec=self.shutdown_grace_sec if grace_sec is None else grace_sec,
        )
        return True

    def close_all(self, *, grace_sec: float | None = None) -> int:
        with self._live_lock:
            entries = list(self._managed_live.values())
            self._managed_live.clear()
        eff_grace = self.shutdown_grace_sec if grace_sec is None else grace_sec
        for proc, pgid, _tail in entries:
            _terminate_process_group(proc, pgid, grace_sec=eff_grace)
        return len(entries)
