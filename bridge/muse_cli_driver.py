#!/usr/bin/env python3
"""Native `MuseCliDriver` and `MuseCliSession` for isolated `muse-cli` Side Chat execution.

Flat standalone module (no top-level `import bridge`; no `playwright` or `camoufox`
imports) wired into `bridge/external_drivers.py` under driver name `"muse_cli"`.

Security & isolation invariants (MC1–MC7):
- Directly reuses single-layer primitives from `bridge/muse_cli_common.py` (never
  invokes `muse_ctl.py` as a subprocess, avoiding nested `flock` deadlock).
- Strictly validates `profile`, whitelisted `muse-cli` executable, `resume_cid`,
  and `download_dir` BEFORE creating any directories or spawning subprocesses.
- Uses `shell=False`, `start_new_session=True`, fixed-order argv (`--` before text),
  minimal secret-free subprocess env (`HOME` / `XDG_CONFIG_HOME` isolated per profile),
  and exclusive `MuseProfileLock` (`profile.lock`).
- Enforces MC6 fail-closed readonly (`readonly=True`, `trust_level="readonly_guest"`,
  `AGY_MEMORY_READONLY=1`, `AGY_RBAC_ROLE=readonly`) with 0 directory writes, 0 `Popen`,
  and 0 artifacts, while permitting authorized `safe` mode jobs (`readonly=False`,
  `trust_level` in `local_worker`/`remote_trusted`).
- Enforces MC7 Side Chat isolation: creates a new Side Chat via `session-start` when
  `resume_cid` is omitted, and NEVER falls back to main-chat `send` if `session-start`
  fails or returns no `thread_id`.
- Enforces MC4 download containment (`collect_and_verify_downloads`) and cleans up
  failed/cancelled/over-quota task download directories with 0 reported artifacts.
- Scrubs all output, error messages, and events through `scrub_muse_secrets`.
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

if __package__:
    if __package__ == "bridge":
        if "agent_driver" in sys.modules and "bridge.agent_driver" not in sys.modules:
            sys.modules["bridge.agent_driver"] = sys.modules["agent_driver"]
        if "muse_cli_common" in sys.modules and "bridge.muse_cli_common" not in sys.modules:
            sys.modules["bridge.muse_cli_common"] = sys.modules["muse_cli_common"]
    from . import agent_driver  # type: ignore
    from . import muse_cli_common as _common  # type: ignore
else:
    _ad_mod = sys.modules.get("bridge.agent_driver")
    if _ad_mod is not None:
        agent_driver = _ad_mod  # type: ignore[assignment]
    else:
        import agent_driver  # type: ignore[no-redef]
    _mc_mod = sys.modules.get("bridge.muse_cli_common")
    if _mc_mod is not None:
        _common = _mc_mod  # type: ignore[assignment]
    else:
        import muse_cli_common as _common  # type: ignore[no-redef]


MUSE_CLI_CAPABILITIES = agent_driver.DriverCapabilities(
    engine_name="muse_cli",
    supports_compact=False,
    supports_resume=True,
    supports_stream_json=False,
    supports_permission_modes=True,
    supports_native_tools=True,
)

_COOKIE_KV_SPLIT_RE = re.compile(r"\s*;\s*")
_THREAD_TEXT_RE = re.compile(r"(?im)\b(?:thread_id|session_id)\s*[:=]\s*([A-Za-z0-9._:-]+)")
_INVALID_THREAD_TOKENS = frozenset({"true", "false", "null", "none", "ok", "error"})
_SECRET_FIELD_NAMES = frozenset(
    {
        "hatch_sess",
        "hatch_token",
        "access_token",
        "refresh_token",
        "otp",
        "passcode",
        "verification_code",
        "cookies",
        "cookies_txt",
        "cookie",
        "authorization",
    }
)


def _extract_secret_values(payload: Any) -> List[str]:
    """Collect sensitive secret values from structured outputs for fail-closed redaction."""
    secrets: List[str] = []
    if isinstance(payload, str):
        for part in _COOKIE_KV_SPLIT_RE.split(payload.strip()):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip().lower() in {"hatch_sess", "hatch_token", "access_token", "refresh_token"} and v.strip():
                    secrets.append(v.strip())
        return secrets
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            kl = str(k).strip().lower()
            if kl in _SECRET_FIELD_NAMES:
                if isinstance(v, str) and v.strip():
                    secrets.append(v.strip())
                    secrets.extend(_extract_secret_values(v))
                elif isinstance(v, (Mapping, list, tuple)):
                    secrets.extend(_extract_secret_values(v))
            elif isinstance(v, (Mapping, list, tuple)):
                secrets.extend(_extract_secret_values(v))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            secrets.extend(_extract_secret_values(item))
    return secrets


def _profile_extra_env(meta: Mapping[str, Any]) -> Dict[str, str]:
    extra: Dict[str, str] = {}
    if meta.get("vm_id") is not None and str(meta.get("vm_id")).strip():
        extra["MUSE_VM_ID"] = str(meta["vm_id"]).strip()
    if meta.get("node_id") is not None and str(meta.get("node_id")).strip():
        extra["MUSE_NODE_ID"] = str(meta["node_id"]).strip()
    return extra


def _parse_json_payload(stdout: str) -> Any:
    raw = str(stdout or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        pass
    for line in reversed(raw.splitlines()):
        cand = line.strip()
        if not cand or not cand.startswith(("{", "[")):
            continue
        try:
            return json.loads(cand)
        except Exception:
            continue
    return None


def _validate_thread_id(raw_tid: Any) -> str:
    if raw_tid is None or isinstance(raw_tid, bool):
        raise ValueError("SIDE_CHAT_START_FAILED: missing thread_id")
    tid = _common._validate_cli_scalar(str(raw_tid).strip(), field_name="thread_id")
    if any(ch.isspace() for ch in tid) or tid.lower() in _INVALID_THREAD_TOKENS:
        raise ValueError(f"SIDE_CHAT_START_FAILED: invalid thread_id {tid!r}")
    return tid


def _parse_session_start_thread_id(stdout: str) -> str:
    """Extract and strictly validate `thread_id` from `muse-cli session-start` output."""
    parsed = _parse_json_payload(stdout)
    if isinstance(parsed, Mapping):
        for key in ("thread_id", "session_id", "id"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return _validate_thread_id(val)
        raise _common.MuseExecutionError(
            "SIDE_CHAT_START_FAILED: session-start JSON output did not contain thread_id/session_id"
        )
    m = _THREAD_TEXT_RE.search(str(stdout or ""))
    if m:
        return _validate_thread_id(m.group(1))
    raise _common.MuseExecutionError(
        "SIDE_CHAT_START_FAILED: unable to parse thread_id from muse-cli session-start output"
    )


def _extract_reply_text(obj: Mapping[str, Any]) -> str:
    reply_obj = obj.get("reply")
    if isinstance(reply_obj, Mapping):
        for k in ("text", "display_text", "content", "response", "message"):
            v = reply_obj.get(k)
            if isinstance(v, str) and v:
                return v
    elif isinstance(reply_obj, str) and reply_obj:
        return reply_obj
    for k in ("response", "result", "text", "content", "message"):
        v = obj.get(k)
        if isinstance(v, str) and v:
            return v
    note = obj.get("note")
    if isinstance(note, str) and note:
        return note
    return ""


def _extract_reported_local_paths(obj: Mapping[str, Any]) -> List[str]:
    paths: List[str] = []
    for key in ("downloads", "artifacts", "files"):
        items = obj.get(key)
        if not isinstance(items, (list, tuple)):
            continue
        for item in items:
            if isinstance(item, str):
                s = item.strip()
                if s and "://" not in s and not s.startswith("/media/raw/"):
                    paths.append(s)
            elif isinstance(item, Mapping):
                cand = item.get("file") or item.get("local_path") or item.get("saved_path")
                if not cand:
                    raw_p = item.get("path")
                    if isinstance(raw_p, str) and "://" not in raw_p and not raw_p.startswith("/media/raw/"):
                        cand = raw_p
                if isinstance(cand, str) and cand.strip():
                    paths.append(cand.strip())
    return paths


def _parse_send_output(stdout: str, *, extra_secrets: List[str]) -> Tuple[str, List[str]]:
    parsed = _parse_json_payload(stdout)
    if isinstance(parsed, Mapping):
        extra_secrets.extend(_extract_secret_values(parsed))
        reply_text = _extract_reply_text(parsed)
        reported_paths = _extract_reported_local_paths(parsed)
        return _common.scrub_muse_secrets(reply_text, extra_secrets=extra_secrets), reported_paths
    return _common.scrub_muse_secrets(str(stdout or "").strip(), extra_secrets=extra_secrets), []


class MuseCliSession(agent_driver.AgentSession):
    """Hardened local `muse-cli` session enforcing Side Chat isolation, single-layer flock, and download bounds."""

    driver_name: str = "muse_cli"
    capabilities: agent_driver.DriverCapabilities = MUSE_CLI_CAPABILITIES

    def __init__(
        self,
        conv: Optional[str],
        mode: Optional[str],
        model: Optional[str],
        effort: Optional[str],
        *,
        profile: str = "",
        job_id: str = "",
        team_id: str = "",
        muse_bin: Optional[str] = None,
        allowed_bins: Optional[Sequence[str]] = None,
        base_dir: Optional[Union[str, os.PathLike[str]]] = None,
        download_root: Optional[Union[str, os.PathLike[str]]] = None,
        download_dir: Optional[Union[str, os.PathLike[str]]] = None,
        timeout_sec: Optional[float] = 120.0,
        wait_sec: Optional[int] = None,
        lock_timeout: float = 30.0,
        max_download_files: int = _common.DEFAULT_MAX_DOWNLOAD_FILES,
        max_download_total_bytes: int = _common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES,
        env: Optional[Mapping[str, str]] = None,
        popen_fn: Any = subprocess.Popen,
        bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
        project: Optional[str] = None,
        workdir: Optional[str] = None,
        scope_key: Optional[str] = None,
        readonly: bool = False,
        untrusted: bool = False,
        is_worktree: bool = False,
        trust_level: Optional[str] = None,
        bus_enable: Optional[bool] = None,
        bus_role: Optional[str] = None,
        max_runtime_mode: Optional[str] = None,
        agent_origin: Optional[str] = None,
        turn_taint_only: bool = False,
        host=None,
    ):
        # MC1/MC2: Validate profile & binary BEFORE touching filesystem or spawning anything.
        self.profile = _common.validate_profile_name(profile)
        self._env_explicit = env is not None
        self._source_env: Dict[str, str] = dict(os.environ) if env is None else dict(env)
        self._allowed_bins = tuple(allowed_bins) if allowed_bins is not None else None
        self.muse_bin = _common.validate_muse_cli_binary(
            muse_bin,
            allowed_bins=self._allowed_bins,
            env=self._source_env,
        )

        clean_conv: Optional[str] = None
        if conv is not None and conv != "":
            clean_conv = _validate_thread_id(conv)

        self.team_id = agent_driver.validate_team_id(team_id)
        raw_jid = str(job_id or "").strip()
        self.job_id = _common._validate_cli_scalar(raw_jid, field_name="job_id") if raw_jid else ""

        self._base_dir = os.path.abspath(os.path.expanduser(str(base_dir))) if base_dir is not None else None
        if self._base_dir is not None and ("\x00" in self._base_dir or any(ord(c) < 32 for c in self._base_dir)):
            raise ValueError(f"INVALID_BASE_DIR: {base_dir!r}")

        self._download_root: Optional[str] = None
        if download_root is not None:
            raw_dr = str(download_root).strip()
            if not raw_dr or "\x00" in raw_dr or any(ord(c) < 32 for c in raw_dr):
                raise _common.DownloadSecurityError(f"INVALID_DOWNLOAD_ROOT: {download_root!r}")
            self._download_root = os.path.abspath(os.path.expanduser(raw_dr))
            _common._reject_if_symlink(self._download_root, "download_root")

        self._download_dir: Optional[str] = None
        if download_dir is not None:
            self._download_dir = _common.validate_download_dir(
                download_dir,
                task_root=self._download_root,
                require_empty=False,
                create=False,
            )

        self.timeout_sec = float(timeout_sec) if timeout_sec is not None and float(timeout_sec) > 0 else None
        if wait_sec is not None:
            w = int(wait_sec)
            if w < 0:
                raise ValueError("INVALID_ARG: wait_sec must be >= 0")
            self.wait_sec: Optional[int] = w
        else:
            self.wait_sec = None
        self.lock_timeout = max(0.0, float(lock_timeout))
        if int(max_download_files) <= 0 or int(max_download_total_bytes) <= 0:
            raise _common.DownloadSecurityError("INVALID_QUOTA: max_download_files and max_download_total_bytes must be positive")
        self._max_download_files = int(max_download_files)
        self._max_download_total_bytes = int(max_download_total_bytes)
        self._popen_fn: Any = popen_fn
        self._bao_runner = bao_runner

        env_ro = _common.is_readonly_mode(bool(readonly), env=self._source_env)
        eff_ro = bool(readonly) or env_ro or (str(trust_level or "").strip().lower() == "readonly_guest")
        eff_init_trust = (
            trust_level
            if trust_level is not None
            else ("readonly_guest" if eff_ro else ("remote_untrusted" if untrusted else "local_worker"))
        )

        sec_ctx = self._init_common_state(
            clean_conv,
            mode,
            model,
            effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=eff_ro,
            untrusted=untrusted,
            is_worktree=is_worktree,
            trust_level=eff_init_trust,
            bus_enable=bus_enable,
            bus_role=bus_role,
            max_runtime_mode=max_runtime_mode,
            agent_origin=agent_origin or "local_bus",
            turn_taint_only=turn_taint_only,
            driver_name="muse_cli",
            capabilities=MUSE_CLI_CAPABILITIES,
            host=host,
        )
        if self.team_id and sec_ctx.team_id != self.team_id:
            self.security_context = agent_driver.build_session_security_context(
                mode,
                scope_key=self.scope_key,
                readonly=eff_ro,
                untrusted=untrusted,
                trust_level=eff_init_trust,
                bus_enable=bus_enable,
                bus_role=bus_role,
                max_runtime_mode=max_runtime_mode,
                team_id=self.team_id,
                agent_origin=agent_origin or "local_bus",
                turn_taint_only=turn_taint_only,
                host=host,
            )

        self._effective_readonly = bool(self.security_context.readonly) or env_ro
        self.event_q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._closed = False
        self._turn_active = False
        self._turn_seq = 0
        self._cancelled = False
        self._cancel_reason = ""
        self._eof_emitted = False
        self._result_emitted = False
        self._active_proc: Optional[subprocess.Popen[Any]] = None
        self._active_proc_starttime: Optional[str] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._exit_code: Optional[int] = None
        self._last_error: str = ""
        self._last_cmds: List[List[str]] = []
        self._last_envs: List[Dict[str, str]] = []

    @property
    def exit_code(self) -> Optional[int]:
        return self._exit_code

    def is_alive(self) -> bool:
        return not self._closed

    def get_stderr_text(self) -> str:
        return self._last_error

    def _safe_job_prefix(self) -> str:
        raw = self.job_id or "muse"
        cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_")
        return cleaned[:48] or "muse"

    def _emit_eof(self) -> None:
        with self._lock:
            if not self._eof_emitted:
                self._eof_emitted = True
                self.event_q.put({"event": "__eof__"})

    def _emit_result_once(self, result_dict: Dict[str, Any]) -> None:
        with self._lock:
            if not self._result_emitted:
                self._result_emitted = True
                self.event_q.put({"event": "result", "result": result_dict})

    def _is_readonly_active(self) -> bool:
        if self._effective_readonly or self.security_context.readonly:
            return True
        if self.security_context.trust_level == "readonly_guest":
            return True
        if _common.is_readonly_mode(False, env=self._source_env):
            return True
        if not self._env_explicit and _common.is_readonly_mode(False):
            return True
        return False

    def _run_plan(
        self,
        plan: _common.MuseExecutionPlan,
        *,
        cwd: Optional[str],
        timeout_sec: Optional[float],
        extra_secrets: Sequence[str],
    ) -> _common.MuseCommandResult:
        def _tracked_popen(*args: Any, **kwargs: Any) -> Any:
            proc = self._popen_fn(*args, **kwargs)
            pid = getattr(proc, "pid", None)
            root_st = _common._read_proc_stat_info(pid)[1] if pid is not None else None
            with self._lock:
                self._active_proc = proc
                self._active_proc_starttime = root_st
                cancelled_now = self._cancelled or self._closed or self._cancel_event.is_set()
            if cancelled_now and pid is not None:
                _common.kill_process_tree(pid, term_timeout=1.0, proc=proc, expected_root_starttime=root_st)
            return proc

        try:
            res = _common.run_muse_execution_plan(
                plan,
                cwd=cwd,
                timeout_sec=timeout_sec,
                cancel_event=self._cancel_event,
                extra_secrets=extra_secrets,
                popen_fn=_tracked_popen,
            )
            self._exit_code = res.returncode
            return res
        except _common.MuseExecutionError as exc:
            if exc.returncode is not None:
                self._exit_code = exc.returncode
            raise
        finally:
            with self._lock:
                self._active_proc = None
                self._active_proc_starttime = None

    def _run_subproc(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: Optional[str],
        timeout_sec: Optional[float],
        extra_secrets: Sequence[str],
    ) -> _common.MuseCommandResult:
        def _tracked_popen(*args: Any, **kwargs: Any) -> Any:
            proc = self._popen_fn(*args, **kwargs)
            pid = getattr(proc, "pid", None)
            root_st = _common._read_proc_stat_info(pid)[1] if pid is not None else None
            with self._lock:
                self._active_proc = proc
                self._active_proc_starttime = root_st
                cancelled_now = self._cancelled or self._closed or self._cancel_event.is_set()
            if cancelled_now and pid is not None:
                _common.kill_process_tree(pid, term_timeout=1.0, proc=proc, expected_root_starttime=root_st)
            return proc

        try:
            res = _common.run_muse_subprocess(
                argv,
                env=env,
                cwd=cwd,
                timeout_sec=timeout_sec,
                cancel_event=self._cancel_event,
                extra_secrets=extra_secrets,
                popen_fn=_tracked_popen,
            )
            self._exit_code = res.returncode
            return res
        except _common.MuseExecutionError as exc:
            if exc.returncode is not None:
                self._exit_code = exc.returncode
            raise
        finally:
            with self._lock:
                self._active_proc = None
                self._active_proc_starttime = None

    def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("MuseCliSession is closed")
            if self._turn_active:
                raise RuntimeError("MuseCliSession already has an active turn")
            self._turn_active = True
            self._turn_seq += 1
            turn_seq = self._turn_seq
            self._eof_emitted = False
            self._result_emitted = False
            self._cancelled = False
            self._cancel_reason = ""
            self._cancel_event.clear()

        if self._is_readonly_active():
            err = "READONLY_DENIED: muse_cli session cannot execute mutating Side Chat tasks in readonly mode"
            self._last_error = err
            with self._lock:
                self._turn_active = False
            self._emit_result_once(
                {
                    "status": "ERROR",
                    "conversation_id": self.cid or "",
                    "response": "",
                    "error": err,
                    "artifacts": [],
                    "artifact_paths": [],
                    "finished_reason": "readonly_denied",
                }
            )
            self._emit_eof()
            return

        if not isinstance(prompt, str) or not prompt or "\x00" in prompt:
            err = "INVALID_ARG: prompt must be a non-empty string without NUL bytes"
            self._last_error = err
            with self._lock:
                self._turn_active = False
            self._emit_result_once(
                {
                    "status": "ERROR",
                    "conversation_id": self.cid or "",
                    "response": "",
                    "error": err,
                    "artifacts": [],
                    "artifact_paths": [],
                    "finished_reason": "invalid_prompt",
                }
            )
            self._emit_eof()
            return

        self.last_used = time.time()
        th = threading.Thread(
            target=self._run_turn,
            args=(prompt, turn_seq),
            name=f"muse-cli-{self.profile}-{turn_seq}",
            daemon=True,
        )
        with self._lock:
            self._worker_thread = th
        th.start()

    def _run_turn(self, prompt: str, turn_seq: int) -> None:
        extra_secrets: List[str] = _extract_secret_values(prompt)
        turn_dl_dir: Optional[str] = None
        cleanup_dl_dir = True
        deadline = (time.monotonic() + self.timeout_sec) if self.timeout_sec is not None else None

        try:
            if self._cancel_event.is_set():
                raise _common.MuseExecutionError("CANCELLED: muse-cli turn cancelled before start")

            resolved_bin = _common.validate_muse_cli_binary(
                self.muse_bin,
                allowed_bins=self._allowed_bins,
                env=self._source_env,
            )
            base_plan = _common.prepare_muse_execution(
                profile=self.profile,
                resolved_bin=resolved_bin,
                muse_args=[],
                base_dir=self._base_dir,
                env=self._source_env,
                bao_runner=self._bao_runner,
                create_profile_dirs=False,
            )
            extra_secrets.extend(base_plan.extra_secrets)

            paths = _common.resolve_profile_paths(self.profile, base_dir=self._base_dir, create=True)
            child_env = base_plan.child_env
            self._last_envs.append(dict(child_env))

            if self._download_root is not None:
                task_root = self._download_root
            elif self._download_dir is not None:
                task_root = os.path.dirname(os.path.abspath(self._download_dir))
            else:
                task_root = os.path.join(paths.profile_dir, "downloads")

            if self._download_dir is not None and turn_seq == 1:
                raw_dl = self._download_dir
            else:
                raw_dl = os.path.join(task_root, f"{self._safe_job_prefix()}_t{turn_seq}_{uuid.uuid4().hex[:8]}")

            turn_dl_dir = _common.validate_download_dir(
                raw_dl,
                task_root=task_root,
                require_empty=True,
                create=True,
            )

            with _common.MuseProfileLock(paths.lock_file, timeout_sec=self.lock_timeout):
                if self._cancel_event.is_set():
                    raise _common.MuseExecutionError("CANCELLED: muse-cli turn cancelled")

                thread_id = self.cid
                if not thread_id:
                    title_raw = f"fed:{self.team_id or 'task'}:{self.job_id or turn_seq}"[:80]
                    start_argv = _common.build_muse_cli_argv(
                        resolved_bin,
                        "session-start",
                        title=title_raw,
                    )
                    start_plan = _common.rebind_execution_plan_args(base_plan, start_argv)
                    self._last_cmds.append(list(start_plan.argv))
                    rem = (deadline - time.monotonic()) if deadline is not None else 60.0
                    if rem <= 0:
                        raise _common.MuseExecutionError(
                            f"TIMEOUT: muse-cli timed out after {self.timeout_sec}s",
                            timed_out=True,
                        )
                    start_res = self._run_plan(
                        start_plan,
                        cwd=task_root,
                        timeout_sec=min(rem, 60.0) if deadline is not None else 60.0,
                        extra_secrets=extra_secrets,
                    )
                    if start_res.returncode != 0:
                        detail = start_res.stderr or start_res.stdout or f"exit {start_res.returncode}"
                        raise _common.MuseExecutionError(
                            f"SIDE_CHAT_START_FAILED: session-start failed (exit={start_res.returncode}): {detail}",
                            returncode=start_res.returncode,
                        )
                    thread_id = _parse_session_start_thread_id(start_res.stdout)
                    self.cid = thread_id

                self.event_q.put({"event": "init", "conversation_id": thread_id})

                if self._cancel_event.is_set():
                    raise _common.MuseExecutionError("CANCELLED: muse-cli turn cancelled")

                rem_send = (deadline - time.monotonic()) if deadline is not None else None
                if rem_send is not None and rem_send <= 0:
                    raise _common.MuseExecutionError(
                        f"TIMEOUT: muse-cli timed out after {self.timeout_sec}s",
                        timed_out=True,
                    )
                if self.wait_sec is not None:
                    eff_wait_sec = self.wait_sec
                elif rem_send is not None:
                    eff_wait_sec = max(1, int(rem_send))
                else:
                    eff_wait_sec = 120

                send_argv = _common.build_muse_cli_argv(
                    resolved_bin,
                    "send",
                    thread=thread_id,
                    text=prompt,
                    wait_sec=eff_wait_sec,
                    download_dir=turn_dl_dir,
                )
                # MC7 invariant: NEVER allow `send` without explicit `--thread=<id>`
                if not any(tok.startswith("--thread=") for tok in send_argv):
                    raise _common.MuseSecurityError("SIDE_CHAT_ISOLATION_ERROR: send missing --thread")

                send_plan = _common.rebind_execution_plan_args(base_plan, send_argv)
                self._last_cmds.append(list(send_plan.argv))
                send_res = self._run_plan(
                    send_plan,
                    cwd=task_root,
                    timeout_sec=rem_send,
                    extra_secrets=extra_secrets,
                )
                if send_res.returncode != 0:
                    detail = send_res.stderr or send_res.stdout or f"exit {send_res.returncode}"
                    raise _common.MuseExecutionError(
                        f"MUSE_SEND_FAILED: send failed (exit={send_res.returncode}): {detail}",
                        returncode=send_res.returncode,
                    )

                reply_text, reported_local_paths = _parse_send_output(
                    send_res.stdout,
                    extra_secrets=extra_secrets,
                )
                artifacts = _common.collect_and_verify_downloads(
                    turn_dl_dir,
                    task_root=task_root,
                    max_files=self._max_download_files,
                    max_total_bytes=self._max_download_total_bytes,
                    reported_paths=reported_local_paths,
                    cleanup_on_error=True,
                )
                cleanup_dl_dir = False

            if reply_text:
                self.event_q.put(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "DONE",
                            "step_index": 1,
                            "text_delta": reply_text,
                        },
                    }
                )
            self._emit_result_once(
                {
                    "status": "SUCCESS",
                    "conversation_id": thread_id,
                    "response": reply_text,
                    "error": "",
                    "artifacts": artifacts,
                    "artifact_paths": [a["path"] for a in artifacts],
                    "finished_reason": "completed",
                }
            )
        except Exception as exc:
            cleanup_dl_dir = True
            if turn_dl_dir and os.path.isdir(turn_dl_dir) and not os.path.islink(turn_dl_dir):
                _common._cleanup_download_dir_contents(os.path.realpath(turn_dl_dir))
            safe_err = _common.scrub_muse_secrets(str(exc), extra_secrets=extra_secrets)
            self._last_error = safe_err
            reason = self._cancel_reason or ("timeout" if getattr(exc, "timed_out", False) else "error")
            self._emit_result_once(
                {
                    "status": "ERROR",
                    "conversation_id": self.cid or "",
                    "response": "",
                    "error": safe_err,
                    "artifacts": [],
                    "artifact_paths": [],
                    "finished_reason": reason,
                }
            )
        finally:
            if cleanup_dl_dir and turn_dl_dir and os.path.isdir(turn_dl_dir) and not os.path.islink(turn_dl_dir):
                _common._cleanup_download_dir_contents(os.path.realpath(turn_dl_dir))
            with self._lock:
                self._turn_active = False
            self._emit_eof()

    def next_event(self, timeout: float = 0.25) -> Optional[Dict[str, Any]]:
        if self._pushback:
            return self._pushback.popleft()
        try:
            return self.event_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def cancel(self, reason: str = "cancelled", *, term_timeout: float = 1.5) -> None:
        with self._lock:
            self._cancelled = True
            if not self._cancel_reason:
                self._cancel_reason = str(reason or "cancelled")
            c_reason = self._cancel_reason
            proc = self._active_proc
            proc_st = self._active_proc_starttime
            worker = self._worker_thread
        self._cancel_event.set()
        if proc is not None and proc.poll() is None and proc.pid is not None:
            _common.kill_process_tree(
                proc.pid,
                term_timeout=term_timeout,
                proc=proc,
                expected_root_starttime=proc_st,
            )
            self._exit_code = proc.returncode
        if worker is not None and worker.is_alive() and worker is not threading.current_thread():
            worker.join(timeout=max(2.0, float(term_timeout) + 1.5))
        with self._lock:
            if worker is None or not worker.is_alive():
                self._turn_active = False
        self._emit_result_once(
            {
                "status": "ERROR",
                "conversation_id": self.cid or "",
                "response": "",
                "error": _common.scrub_muse_secrets(c_reason),
                "artifacts": [],
                "artifact_paths": [],
                "finished_reason": c_reason,
            }
        )
        self._emit_eof()

    def close(self, force: bool = False, term_timeout: Optional[float] = None) -> None:
        t_out = (1.0 if force else 2.0) if term_timeout is None else float(term_timeout)
        self.cancel(reason="closed", term_timeout=t_out)
        with self._lock:
            self._closed = True


class MuseCliDriver(agent_driver.AgentDriver):
    """Pluggable native driver for isolated local `muse-cli` Side Chat sessions."""

    name: str = "muse_cli"
    capabilities: agent_driver.DriverCapabilities = MUSE_CLI_CAPABILITIES

    def spawn_session(
        self,
        conv,
        mode,
        model,
        effort,
        *,
        profile: str = "",
        job_id: str = "",
        team_id: str = "",
        muse_bin: Optional[str] = None,
        allowed_bins: Optional[Sequence[str]] = None,
        base_dir: Optional[Union[str, os.PathLike[str]]] = None,
        download_root: Optional[Union[str, os.PathLike[str]]] = None,
        download_dir: Optional[Union[str, os.PathLike[str]]] = None,
        timeout_sec: Optional[float] = 120.0,
        wait_sec: Optional[int] = None,
        lock_timeout: float = 30.0,
        max_download_files: int = _common.DEFAULT_MAX_DOWNLOAD_FILES,
        max_download_total_bytes: int = _common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES,
        env: Optional[Mapping[str, str]] = None,
        popen_fn: Any = subprocess.Popen,
        bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
        trust_level=None,
        bus_enable=None,
        bus_role=None,
        max_runtime_mode=None,
        agent_origin=None,
        turn_taint_only=False,
        host=None,
    ) -> MuseCliSession:
        return MuseCliSession(
            conv,
            mode,
            model,
            effort,
            profile=profile,
            job_id=job_id,
            team_id=team_id,
            muse_bin=muse_bin,
            allowed_bins=allowed_bins,
            base_dir=base_dir,
            download_root=download_root,
            download_dir=download_dir,
            timeout_sec=timeout_sec,
            wait_sec=wait_sec,
            lock_timeout=lock_timeout,
            max_download_files=max_download_files,
            max_download_total_bytes=max_download_total_bytes,
            env=env,
            popen_fn=popen_fn,
            bao_runner=bao_runner,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=readonly,
            untrusted=untrusted,
            is_worktree=is_worktree,
            trust_level=trust_level,
            bus_enable=bus_enable,
            bus_role=bus_role,
            max_runtime_mode=max_runtime_mode,
            agent_origin=agent_origin,
            turn_taint_only=turn_taint_only,
            host=host,
        )
