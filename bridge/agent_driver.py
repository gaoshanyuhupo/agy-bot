"""Pluggable Agent Driver abstraction, registry, common security boundary, and `AgyDriver` / `AgySession`.

Architecture & Future Multi-Engine Onboarding (ACP / Claude Code / Codex CLI)
=============================================================================
This flat module decouples `bridge/bridge.py` from any single CLI backend while
enforcing shared security and isolation invariants at the `AgentSession` base layer:

1. **Normalized Stream Event Contract**:
   Every `AgentSession` emits normalized event dicts from `next_event(timeout)`:
   - `{"event": "init", "conversation_id": "<cid>"}`
   - `{"event": "step_update", "step_update": {"step_type": "tool", "state": "ACTIVE"|"DONE", "step_index": int, "tool_name": str, "tool_info": dict, "duration_seconds": float?}}`
   - `{"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE"|"DONE", "step_index": int, "text_delta": str, "thinking_delta": str?}}`
   - `{"event": "step_update", "step_update": {"step_type": "checkpoint", "state": "ACTIVE"|"DONE", "step_index": int, "duration_seconds": float?}}`
   - `{"event": "result", "result": {"status": "SUCCESS"|"ERROR"|"WAITING", "conversation_id": str?, "response": str?, "error": str?, "usage": dict?, "denied_actions": list?, "finished_reason": str?}}`
   - `{"event": "__eof__"}`

2. **Onboarding a New Backend Driver (e.g., ACP / Claude Code / Codex CLI)**:
   - Declare a `DriverCapabilities(engine_name="claude_code", supports_compact=..., ...)`
     so `bridge.py` knows whether `/compact`, session resume, or native tools apply.
   - Subclass `AgentSession` and call `self._init_common_state(...)` in `__init__` so
     readonly/untrusted downgrade, `AGY_RBAC_ROLE="readonly"`, untrusted observer/memory
     env flags, bot isolation env, and cross-driver `matches()` checks are inherited
     automatically instead of re-implemented per driver.
   - Use `build_base_session_env(self.security_context, scope_key=self.scope_key)` and
     `enforce_readonly_cli_args(cmd, self.security_context)` before spawning subprocesses.
   - Translate engine-native JSONL/JSON-RPC/ACP notifications (e.g. Claude Code
     `stream-json` `assistant`/`content_block_delta`/`tool_use`/`result`, Codex CLI
     `item.started`/`item.completed`/`turn.completed`, or ACP `session/update`) into the
     normalized event dicts above inside the driver's reader loop.
   - Subclass `AgentDriver` implementing `spawn_session(...)` and register it via:
     `agent_driver.register_driver("claude_code", ClaudeCodeDriver())`, then select it
     via `AGY_AGENT_DRIVER=claude_code` or explicit `driver="claude_code"` parameter.
   - Unknown driver names ALWAYS fail closed with `UnknownDriverError` (never silently
     falling back to `"agy"`).

Standalone-capable flat module (no top-level `import bridge`). When wired into
`bridge/bridge.py`, call `bind_host(bridge_module)` so dynamic config and
callbacks resolve at call time without circular imports.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import collections
import dataclasses
import inspect
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence

_host = None


def bind_host(host):
    """Bind the runtime bridge host module (or namespace) for lazy attribute resolution."""
    global _host
    _host = host
    return host


def _resolve_host(host=None):
    return host if host is not None else _host


def _host_attr(name: str, default: Any = None, *, host=None) -> Any:
    h = _resolve_host(host)
    if h is None:
        return default
    return getattr(h, name, default)


def _host_log(msg: str, *, host=None) -> None:
    fn = _host_attr("log", None, host=host)
    if callable(fn):
        fn(msg)


# ---------------------------------------------------------------- Process Tree Safe Termination
def _read_proc_stat_info(pid, proc_root="/proc"):
    """Read `(state, starttime)` from `/proc/<pid>/stat` using `rfind(')')` (safe for spaces/parens in comm)."""
    stat_path = os.path.join(proc_root, str(pid), "stat")
    try:
        with open(stat_path, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
    except OSError:
        return None, None
    idx = raw.rfind(")")
    if idx < 0:
        return None, None
    rest = raw[idx + 2:].split()
    if len(rest) <= 19:
        return None, None
    return rest[0], rest[19]


def _read_proc_starttime(pid, proc_root="/proc"):
    """Return process `starttime` (post-comm index 19) from `/proc/<pid>/stat`, or None."""
    _state, starttime = _read_proc_stat_info(pid, proc_root=proc_root)
    return starttime


def _read_proc_euid(pid, proc_root="/proc"):
    """Return effective UID from `/proc/<pid>/status` (`Uid:` line), or None on failure."""
    status_path = os.path.join(proc_root, str(pid), "status")
    try:
        with open(status_path, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
    except OSError:
        return None
    for line in raw.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            try:
                if len(parts) >= 3:
                    return int(parts[2])
                if len(parts) == 2:
                    return int(parts[1])
            except ValueError:
                return None
            return None
    return None


def _list_proc_children(pid, proc_root="/proc"):
    """Return direct child PIDs from `/proc/<pid>/task/*/children`."""
    task_dir = os.path.join(proc_root, str(pid), "task")
    children = []
    try:
        tids = os.listdir(task_dir)
    except OSError:
        return children
    for tid in tids:
        cpath = os.path.join(task_dir, tid, "children")
        try:
            with open(cpath, "r", encoding="utf-8", errors="ignore") as fh:
                data = fh.read().strip()
        except OSError:
            continue
        if not data:
            continue
        for tok in data.split():
            try:
                cpid = int(tok)
                if cpid > 1:
                    children.append(cpid)
            except ValueError:
                continue
    return children


def _collect_descendant_pids(root_pid, proc_root="/proc"):
    """Recursively collect all descendant PIDs of `root_pid` (excluding `root_pid` itself)."""
    descendants = []
    visited = {root_pid}
    dq = collections.deque([root_pid])
    while dq:
        cur = dq.popleft()
        for cpid in _list_proc_children(cur, proc_root=proc_root):
            if cpid <= 1 or cpid in visited:
                continue
            visited.add(cpid)
            descendants.append(cpid)
            dq.append(cpid)
    return descendants


def _kill_process_tree(root_pid, term_timeout=2.0, proc_root="/proc", proc=None, expected_root_starttime=None):
    """Safely terminate and kill `root_pid` and all verified descendants (including detached setsid subtrees).

    Fail-closed guards before both SIGTERM and SIGKILL:
    1. Permanently excludes PID <= 1, self PID, and any process sharing our own PGID.
    2. Requires `/proc/<pid>/status` effective UID == `os.geteuid()`.
    3. Verifies `/proc/<pid>/stat` `starttime` (parsed via `rfind(')')`) for `root_pid` upfront (when provided)
       and for every target before SIGTERM/SIGKILL to prevent PID reuse.
    4. Only uses `os.killpg(root_pgid, ...)` when `root_pgid == root_pid` and `root_pgid != my_pgid`.
    """
    try:
        root_pid = int(root_pid)
    except (TypeError, ValueError):
        return
    my_pid = os.getpid()
    my_pgid = os.getpgrp()
    my_euid = os.geteuid()
    if root_pid <= 1 or root_pid == my_pid:
        return

    def _validate_target(pid, expected_starttime=None):
        if pid <= 1 or pid == my_pid:
            return False, None, None
        try:
            pgid = os.getpgid(pid)
        except OSError:
            return False, None, None
        if pgid <= 1 or pgid == my_pgid:
            return False, None, None
        euid = _read_proc_euid(pid, proc_root=proc_root)
        if euid is None or euid != my_euid:
            return False, None, None
        state, st = _read_proc_stat_info(pid, proc_root=proc_root)
        if st is None or state in ("Z", "X"):
            return False, None, None
        if expected_starttime is not None and str(st) != str(expected_starttime):
            return False, None, None
        return True, st, pgid

    # Fail-closed upfront check on `root_pid` (UID, PGID, state, and optional expected starttime).
    root_ok, root_st, root_pgid = _validate_target(root_pid, expected_starttime=expected_root_starttime)
    if not root_ok:
        if proc is not None:
            try:
                proc.poll()
            except Exception:
                pass
        return

    # Snapshot full descendant tree BEFORE killing root so detached setsid children are captured before reparenting.
    targets = {root_pid: (root_st, root_pgid)}
    descendants = _collect_descendant_pids(root_pid, proc_root=proc_root)
    for pid in descendants:
        ok, st, pgid = _validate_target(pid)
        if ok:
            targets[pid] = (st, pgid)

    can_killpg = root_pgid == root_pid and root_pgid > 1 and root_pgid != my_pgid
    killpg_term_sent = False
    if can_killpg:
        r_ok, _rst, cur_rpgid = _validate_target(root_pid, expected_starttime=root_st)
        if r_ok and cur_rpgid == root_pid:
            try:
                os.killpg(root_pgid, signal.SIGTERM)
                killpg_term_sent = True
            except OSError:
                pass

    for pid, (st, _orig_pgid) in list(targets.items()):
        ok, _cur_st, cur_pgid = _validate_target(pid, expected_starttime=st)
        if not ok:
            continue
        if pid == root_pid and killpg_term_sent and cur_pgid == root_pgid:
            continue
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    wait_budget = max(0.0, float(term_timeout or 0.0))
    deadline = time.monotonic() + wait_budget
    while True:
        if proc is not None:
            try:
                proc.poll()
            except Exception:
                pass
        alive = []
        for pid, (st, _orig_pgid) in list(targets.items()):
            ok, _cur_st, cur_pgid = _validate_target(pid, expected_starttime=st)
            if ok:
                alive.append((pid, st, cur_pgid))
        if not alive:
            return
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        time.sleep(min(0.05, rem))

    killpg_kill_sent = False
    if can_killpg:
        root_ok_kill, _rst, cur_rpgid = _validate_target(root_pid, expected_starttime=root_st)
        if root_ok_kill and cur_rpgid == root_pid:
            try:
                os.killpg(root_pgid, signal.SIGKILL)
                killpg_kill_sent = True
            except OSError:
                pass

    for pid, (st, _orig_pgid) in list(targets.items()):
        ok, _cur_st, cur_pgid = _validate_target(pid, expected_starttime=st)
        if not ok:
            continue
        if pid == root_pid and killpg_kill_sent and cur_pgid == root_pgid:
            continue
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    if proc is not None:
        try:
            if proc.poll() is None:
                proc.wait(timeout=1.0)
        except Exception:
            pass


# ---------------------------------------------------------------- Driver Capabilities & Security Boundary
SIGNAL_TERMINATION_EXIT_CODES = frozenset({-15, 143, -2, 130})

TRUST_ORDER: Dict[str, int] = {
    "local_admin": 4,
    "local_worker": 3,
    "remote_trusted": 2,
    "remote_untrusted": 1,
    "readonly_guest": 0,
}
_TRUST_BY_RANK: Dict[int, str] = {rank: name for name, rank in TRUST_ORDER.items()}

TEAM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")

_READONLY_FORBIDDEN_CLI_FLAGS = frozenset(
    {
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-allow-all",
        "--yolo",
        "-y",
        "--full-auto",
        "--auto-approve",
        "--accept-edits",
        "--approve",
        "--api-key",
        "--extension",
        "-e",
    }
)

_READONLY_FORBIDDEN_APPROVAL_VALS = frozenset(
    {
        "yolo",
        "never",
        "auto_edit",
        "auto-edit",
        "full-auto",
        "auto",
        "bypass",
        "on-failure",
        "always",
        "true",
        "1",
        "yes",
    }
)

_READONLY_ALLOWED_APPROVAL_VALS = frozenset({"on-request", "untrusted", "suggest"})
_READONLY_ALLOWED_SANDBOX_VALS = frozenset({"read-only", "readonly"})
_READONLY_ALLOWED_PERMISSION_MODES = frozenset({"plan", "default", "readonly"})
_READONLY_ALLOWED_TOOLS = frozenset(
    {
        "read",
        "glob",
        "grep",
        "find",
        "ls",
        "read_file",
        "list_dir",
        "find_by_name",
        "grep_search",
        "view_file",
        "view_file_outline",
        "view_code_item",
    }
)

_READONLY_FORBIDDEN_CLI_KV_FLAGS: Dict[str, FrozenSet[str]] = {
    "--approval-mode": _READONLY_FORBIDDEN_APPROVAL_VALS,
    "--permission-mode": frozenset({"bypasspermissions", "dontask", "acceptedits", "auto", "yolo", "fullauto"}),
    "--ask-for-approval": _READONLY_FORBIDDEN_APPROVAL_VALS,
    "-a": _READONLY_FORBIDDEN_APPROVAL_VALS,
    "--sandbox": frozenset({"danger-full-access", "workspace-write"}),
    "-s": frozenset({"danger-full-access", "workspace-write"}),
}


def validate_team_id(team_id: Any) -> str:
    """Strictly validate `team_id` (`""` or `^[a-z0-9][a-z0-9_-]{1,63}$`, no traversal chars)."""
    if team_id is None or team_id == "":
        return ""
    if not isinstance(team_id, str):
        raise ValueError(f"Invalid team_id type: {type(team_id).__name__}")
    if "." in team_id or "/" in team_id or "\\" in team_id or "\x00" in team_id:
        raise ValueError(f"Unsafe team_id value: {team_id!r}")
    if not TEAM_ID_RE.fullmatch(team_id):
        raise ValueError(f"Invalid team_id format: {team_id!r} (expected ^[a-z0-9][a-z0-9_-]{{1,63}}$)")
    return team_id


def normalize_trust_level(level: Any, *, default: str = "remote_untrusted") -> str:
    """Normalize a trust level against `TRUST_ORDER` (fail-closed to `readonly_guest` on unknown explicit value)."""
    if level is None:
        return default
    raw = str(level).strip().lower()
    if not raw:
        return default
    if raw in TRUST_ORDER:
        return raw
    return "readonly_guest"


def min_trust_level(a: Any, b: Any, *, default: str = "remote_untrusted") -> str:
    """Return the monotonically lower trust level between `a` and `b` according to `TRUST_ORDER`."""
    na = normalize_trust_level(a, default=default)
    nb = normalize_trust_level(b, default=default)
    return _TRUST_BY_RANK[min(TRUST_ORDER[na], TRUST_ORDER[nb])]


def min_runtime_mode(a: Optional[str], b: Optional[str], *, default: str = "safe") -> str:
    """Return the monotonically stricter runtime mode (`safe` < `auto`)."""
    present: List[str] = []
    for raw in (a, b):
        s = str(raw or "").strip().lower()
        if not s:
            continue
        present.append("auto" if s == "auto" else "safe")
    if not present:
        return default
    return "safe" if "safe" in present else "auto"


class UnknownDriverError(ValueError):
    """Raised fail-closed when a requested agent driver is not registered."""


@dataclasses.dataclass(frozen=True)
class DriverCapabilities:
    """Declarative feature capability matrix for a pluggable Agent Driver."""

    engine_name: str
    supports_compact: bool = False
    supports_resume: bool = True
    supports_stream_json: bool = True
    supports_permission_modes: bool = True
    supports_native_tools: bool = True
    supports_transcript_liveness: bool = False


AGY_CAPABILITIES = DriverCapabilities(
    engine_name="agy",
    supports_compact=True,
    supports_resume=True,
    supports_stream_json=True,
    supports_permission_modes=True,
    supports_native_tools=True,
    supports_transcript_liveness=True,
)


@dataclasses.dataclass(frozen=True)
class SessionSecurityContext:
    """Immutable security boundary enforced across ALL AgentSession implementations."""

    readonly: bool
    untrusted: bool
    effective_mode: str
    bus_enable: bool
    bus_role: str
    rbac_role: str
    allow_skip_permissions: bool
    trust_level: str = "local_admin"
    team_id: str = ""
    agent_origin: str = "local_bus"
    turn_taint_only: bool = False


def build_session_security_context(
    mode: Optional[str],
    *,
    scope_key: str,
    readonly: bool = False,
    untrusted: bool = False,
    bus_role: Optional[str] = None,
    bus_enable: Optional[bool] = None,
    trust_level: Optional[str] = None,
    team_id: str = "",
    agent_origin: str = "local_bus",
    max_runtime_mode: Optional[str] = None,
    turn_taint_only: bool = False,
    host=None,
) -> SessionSecurityContext:
    """Compute canonical fail-closed security context shared by every Agent Driver.

    Invariants (never overridable by driver subclasses):
    - `readonly=True` or `trust_level="readonly_guest"` ALWAYS forces `effective_mode="safe"`,
      `allow_skip_permissions=False`, `bus_enable=False`, `rbac_role="readonly"`, and `untrusted=True`.
    - `untrusted=True`, `trust_level <= "remote_untrusted"`, or `agent_origin.startswith("remote")`
      forces `trust_level <= "remote_untrusted"`, `untrusted=True`, and injects observer/readonly
      memory env vars (PreToolUse guardrails remain active), WITHOUT forcing `effective_mode="safe"`
      or disabling `allow_skip_permissions` for non-readonly sessions.
    - `team_id` is strictly validated against `TEAM_ID_RE` (raises `ValueError` on invalid/traversal input).
    """
    clean_team_id = validate_team_id(team_id)
    clean_origin = str(agent_origin or "local_bus").strip().lower() or "local_bus"
    is_remote_origin = clean_origin.startswith("remote")

    ro = bool(readonly)
    eff_turn_taint_only = bool(turn_taint_only) and (not ro) and (not is_remote_origin)
    untr = bool(untrusted) or ro or is_remote_origin or eff_turn_taint_only

    default_trust = "readonly_guest" if ro else ("remote_untrusted" if untr else "local_admin")
    eff_trust = normalize_trust_level(trust_level, default=default_trust)
    if ro:
        eff_trust = min_trust_level(eff_trust, "readonly_guest")
    if untr or is_remote_origin:
        eff_trust = min_trust_level(eff_trust, "remote_untrusted")
    if eff_trust == "readonly_guest":
        ro = True
        untr = True
        eff_turn_taint_only = False
    if TRUST_ORDER[eff_trust] <= TRUST_ORDER["remote_untrusted"]:
        untr = True

    if ro:
        eff_mode = "safe"
    elif max_runtime_mode:
        eff_mode = min_runtime_mode(mode, max_runtime_mode, default="safe")
    else:
        eff_mode = mode if mode is not None else "safe"
    allow_skip = (eff_mode == "auto") and (not ro)

    if bus_role is not None:
        eff_bus_role = str(bus_role)
    else:
        role_fn = _host_attr("_current_bot_role", None, host=host)
        if callable(role_fn):
            grp_fn = _host_attr("_group_chat_id_from_scope", None, host=host)
            grp_cid = grp_fn(scope_key) if callable(grp_fn) else None
            role_kw = _filter_supported_kwargs(role_fn, {"chat_id": grp_cid}) if grp_cid is not None else {}
            eff_bus_role = str(role_fn(**role_kw))
        else:
            eff_bus_role = "peer"

    if ro:
        eff_bus_enable = False
    elif bus_enable is not None:
        eff_bus_enable = bool(bus_enable)
    else:
        bus_fn = _host_attr("_desired_bus_enable", None, host=host)
        eff_bus_enable = bool(bus_fn(scope_key)) if callable(bus_fn) else False

    return SessionSecurityContext(
        readonly=ro,
        untrusted=untr,
        effective_mode=eff_mode if eff_mode is not None else "safe",
        bus_enable=eff_bus_enable,
        bus_role=eff_bus_role,
        rbac_role="readonly" if ro else "admin",
        allow_skip_permissions=allow_skip,
        trust_level=eff_trust,
        team_id=clean_team_id,
        agent_origin=clean_origin,
        turn_taint_only=eff_turn_taint_only,
    )


def _check_readonly_config_kv(raw_kv: str, display_tok: str) -> None:
    """Validate `-c` / `--config` key=value settings against readonly/untrusted security policy."""
    s = str(raw_kv or "").strip()
    if "=" not in s:
        raise ValueError(f"Forbidden config CLI flag in readonly/untrusted session: {display_tok!r}")
    k_raw, v_raw = s.split("=", 1)
    key = k_raw.strip().lower().replace("-", "_")
    val = v_raw.strip().strip("'\"").strip().lower()
    if key in ("sandbox_mode", "sandbox"):
        if val not in _READONLY_ALLOWED_SANDBOX_VALS:
            raise ValueError(f"Forbidden sandbox config in readonly/untrusted session: {display_tok!r}")
    elif key in ("approval_policy", "approval_mode", "ask_for_approval"):
        if val not in _READONLY_ALLOWED_APPROVAL_VALS:
            raise ValueError(f"Forbidden approval config in readonly/untrusted session: {display_tok!r}")
    elif key in ("permission_mode",):
        norm_pm = val.replace("-", "").replace("_", "")
        if norm_pm not in _READONLY_ALLOWED_PERMISSION_MODES:
            raise ValueError(f"Forbidden permission_mode config in readonly/untrusted session: {display_tok!r}")
    elif key in (
        "dangerously_skip_permissions",
        "allow_dangerously_skip_permissions",
        "dangerously_bypass_approvals_and_sandbox",
        "full_auto",
        "yolo",
        "auto_approve",
    ):
        if val not in ("false", "0", "no", "off"):
            raise ValueError(f"Forbidden bypass config in readonly/untrusted session: {display_tok!r}")
    elif key in ("allowed_tools", "allowedtools", "tools"):
        _check_readonly_allowed_tools(val, display_tok)


def _check_readonly_allowed_tools(raw_tools: str, display_tok: str) -> None:
    """Reject any non-readonly/mutating/shell/wildcard/additive tool in `--allowedTools` / `--tools` / `-t`."""
    tokens = [t.strip() for t in re.split(r"[,\s]+", str(raw_tools or "").strip()) if t.strip()]
    if not tokens:
        raise ValueError(f"Forbidden empty tool allowlist flag in readonly/untrusted session: {display_tok!r}")
    for item in tokens:
        if item.startswith(("+", "-")) or "*" in item:
            raise ValueError(
                f"Forbidden wildcard/additive tool {item!r} in readonly/untrusted session: {display_tok!r}"
            )
        base = item.split("(", 1)[0].strip().lower()
        if base not in _READONLY_ALLOWED_TOOLS:
            raise ValueError(
                f"Forbidden mutating/exec tool {item!r} in readonly/untrusted session: {display_tok!r}"
            )


def _is_pi_cli_command(args: Sequence[str]) -> bool:
    """Return True if `args` targets Pi (`pi`, `pi.js`, `pi.mjs`, `pi.cmd`, `pi-coding-agent`, or `--mode rpc`)."""
    if not args:
        return False
    prog = str(args[0] or "").strip().lower()
    base = os.path.basename(prog)
    if base in ("pi", "pi.js", "pi.mjs", "pi.cmd", "pi.exe"):
        return True
    for tok in args[:3]:
        if "pi-coding-agent" in str(tok or "").strip().lower():
            return True
    for idx in range(1, len(args)):
        t = str(args[idx] or "").strip().lower()
        if t == "--mode=rpc":
            return True
        if t == "--mode" and idx + 1 < len(args) and str(args[idx + 1] or "").strip().lower() == "rpc":
            return True
    return False


def _looks_like_guarded_cli_flag(token: str) -> bool:
    """Return True if single-token `token` (no whitespace) is a forbidden or policy-checked CLI flag."""
    s = str(token or "").strip()
    if not s.startswith("-") or any(ch.isspace() for ch in s):
        return False
    low = s.lower()
    flag = low.partition("=")[0].strip()
    if low in _READONLY_FORBIDDEN_CLI_FLAGS or flag in _READONLY_FORBIDDEN_CLI_FLAGS:
        return True
    if flag in (
        "--sandbox",
        "-s",
        "--ask-for-approval",
        "-a",
        "--approval-mode",
        "--permission-mode",
        "--config",
        "-c",
        "--allowedtools",
        "--allowed-tools",
        "--tools",
        "-t",
    ):
        return True
    if not low.startswith("--") and len(low) > 2 and low.startswith(("-s", "-a", "-t", "-c", "-e")):
        return True
    return False


def enforce_readonly_cli_args(cmd: Sequence[str], sec_ctx: SessionSecurityContext) -> List[str]:
    """Fail-closed guard ensuring readonly or safe-mode sessions NEVER receive bypass or write-enabling CLI flags."""
    args = list(cmd)
    if not (sec_ctx.readonly or not sec_ctx.allow_skip_permissions):
        return args
    is_pi = _is_pi_cli_command(args)
    n = len(args)
    i = 0
    while i < n:
        tok = args[i]
        low = str(tok or "").strip().lower()
        if not low:
            i += 1
            continue
        # Do not inspect the free-text prompt payload following `-p` / `--prompt` on non-Pi CLIs,
        # but NEVER skip subsequent tokens on Pi (where `-p` is boolean `--print`) and NEVER skip
        # a single-token guarded/blacklisted CLI flag on any CLI.
        if low in ("-p", "--prompt"):
            if is_pi:
                i += 1
                continue
            next_tok = args[i + 1] if i + 1 < n else ""
            if _looks_like_guarded_cli_flag(str(next_tok or "")):
                i += 1
                continue
            i += 2
            continue
        if low.startswith("-p=") or low.startswith("--prompt="):
            i += 1
            continue

        if low in _READONLY_FORBIDDEN_CLI_FLAGS:
            raise ValueError(f"Forbidden permission-bypass CLI flag in readonly/untrusted session: {tok!r}")

        if is_pi and low == "-a":
            raise ValueError(f"Forbidden Pi approval CLI flag in readonly/untrusted session: {tok!r}")

        flag, eq, val = low.partition("=")
        if eq:
            flag_s = flag.strip()
            val_s = val.strip().strip("'\"")
            if flag_s in _READONLY_FORBIDDEN_CLI_FLAGS:
                raise ValueError(f"Forbidden permission-bypass CLI flag in readonly/untrusted session: {tok!r}")
            if is_pi and flag_s == "-a":
                raise ValueError(f"Forbidden Pi approval CLI flag in readonly/untrusted session: {tok!r}")
            if flag_s in ("--sandbox", "-s"):
                if val_s not in _READONLY_ALLOWED_SANDBOX_VALS:
                    raise ValueError(f"Forbidden sandbox CLI flag in readonly/untrusted session: {tok!r}")
            elif flag_s in ("--ask-for-approval", "-a", "--approval-mode"):
                if val_s not in _READONLY_ALLOWED_APPROVAL_VALS:
                    raise ValueError(f"Forbidden approval CLI flag in readonly/untrusted session: {tok!r}")
            elif flag_s == "--permission-mode":
                norm_pm = val_s.replace("-", "").replace("_", "")
                if norm_pm not in _READONLY_ALLOWED_PERMISSION_MODES:
                    raise ValueError(f"Forbidden permission-mode CLI flag in readonly/untrusted session: {tok!r}")
            elif flag_s in ("--config", "-c"):
                _check_readonly_config_kv(str(tok).split("=", 1)[1], str(tok))
            elif flag_s.startswith("-c") and len(flag_s) > 2:
                _check_readonly_config_kv(str(tok)[2:], str(tok))
            elif flag_s in ("--allowedtools", "--allowed-tools", "--tools", "-t"):
                _check_readonly_allowed_tools(val_s, str(tok))
            elif not flag_s.startswith("--") and flag_s.startswith("-s") and len(flag_s) > 2:
                attached = low[2:].lstrip("=").strip("'\"")
                if attached not in _READONLY_ALLOWED_SANDBOX_VALS:
                    raise ValueError(f"Forbidden short sandbox CLI flag in readonly/untrusted session: {tok!r}")
            elif not flag_s.startswith("--") and flag_s.startswith("-t") and len(flag_s) > 2:
                attached = str(tok).strip()[2:].lstrip("=").strip("'\"")
                _check_readonly_allowed_tools(attached, str(tok))
            elif not flag_s.startswith("--") and flag_s.startswith("-e") and len(flag_s) > 2:
                raise ValueError(f"Forbidden extension CLI flag in readonly/untrusted session: {tok!r}")
            elif not flag_s.startswith("--") and flag_s.startswith("-a") and len(flag_s) > 2:
                if is_pi:
                    raise ValueError(f"Forbidden Pi approval CLI flag in readonly/untrusted session: {tok!r}")
                attached = low[2:].lstrip("=").strip("'\"")
                if attached not in _READONLY_ALLOWED_APPROVAL_VALS:
                    raise ValueError(f"Forbidden short approval CLI flag in readonly/untrusted session: {tok!r}")
            i += 1
            continue

        # Two-token flags
        if low in ("--sandbox", "-s"):
            next_tok = args[i + 1] if i + 1 < n else ""
            next_low = str(next_tok or "").strip().strip("'\"").lower()
            if next_low not in _READONLY_ALLOWED_SANDBOX_VALS:
                raise ValueError(
                    f"Forbidden sandbox CLI flag in readonly/untrusted session: {tok!r} {next_tok!r}"
                )
            i += 2
            continue
        if low in ("--ask-for-approval", "-a", "--approval-mode"):
            next_tok = args[i + 1] if i + 1 < n else ""
            next_low = str(next_tok or "").strip().strip("'\"").lower()
            if next_low not in _READONLY_ALLOWED_APPROVAL_VALS:
                raise ValueError(
                    f"Forbidden approval CLI flag in readonly/untrusted session: {tok!r} {next_tok!r}"
                )
            i += 2
            continue
        if low == "--permission-mode":
            next_tok = args[i + 1] if i + 1 < n else ""
            norm_pm = str(next_tok or "").strip().strip("'\"").lower().replace("-", "").replace("_", "")
            if norm_pm not in _READONLY_ALLOWED_PERMISSION_MODES:
                raise ValueError(
                    f"Forbidden permission-mode CLI flag in readonly/untrusted session: {tok!r} {next_tok!r}"
                )
            i += 2
            continue
        if low in ("--config", "-c"):
            next_tok = args[i + 1] if i + 1 < n else ""
            _check_readonly_config_kv(str(next_tok or ""), f"{tok!r} {next_tok!r}")
            i += 2
            continue
        if low in ("--allowedtools", "--allowed-tools", "--tools", "-t"):
            next_tok = args[i + 1] if i + 1 < n else ""
            _check_readonly_allowed_tools(str(next_tok or ""), f"{tok!r} {next_tok!r}")
            i += 2
            continue

        # Attached short-flag forms: `-sworkspace-write`, `-anever`, `-capproval_policy=never`, `-tbash`, `-e/tmp/x.ts`
        if not low.startswith("--") and low.startswith("-s") and len(low) > 2:
            attached = low[2:].lstrip("=").strip("'\"")
            if attached not in _READONLY_ALLOWED_SANDBOX_VALS:
                raise ValueError(f"Forbidden short sandbox CLI flag in readonly/untrusted session: {tok!r}")
        elif not low.startswith("--") and low.startswith("-a") and len(low) > 2:
            if is_pi:
                raise ValueError(f"Forbidden Pi approval CLI flag in readonly/untrusted session: {tok!r}")
            attached = low[2:].lstrip("=").strip("'\"")
            if attached not in _READONLY_ALLOWED_APPROVAL_VALS:
                raise ValueError(f"Forbidden short approval CLI flag in readonly/untrusted session: {tok!r}")
        elif not low.startswith("--") and low.startswith("-e") and len(low) > 2:
            raise ValueError(f"Forbidden extension CLI flag in readonly/untrusted session: {tok!r}")
        elif not low.startswith("--") and low.startswith("-t") and len(low) > 2:
            attached = str(tok)[2:].lstrip("=").strip("'\"")
            _check_readonly_allowed_tools(attached, str(tok))
        elif not low.startswith("--") and low.startswith("-c") and len(low) > 2:
            attached_raw = str(tok)[2:].lstrip("=")
            if "=" in attached_raw:
                _check_readonly_config_kv(attached_raw, str(tok))

        i += 1
    return args


AUTO_COMPACT_MIN_TOKENS = 50000
AUTO_COMPACT_MAX_TOKENS = 480000
_STRICT_UINT_RE = re.compile(r"^[0-9]+$")


def parse_auto_compact_override_env(raw: Any) -> Optional[int]:
    """Strictly parse an auto-compact token threshold from an env/callback value (fail-closed)."""
    if raw is None or isinstance(raw, bool):
        return None
    s = str(raw).strip()
    if not s or not _STRICT_UINT_RE.match(s):
        return None
    try:
        val = int(s, 10)
    except (TypeError, ValueError):
        return None
    if AUTO_COMPACT_MIN_TOKENS <= val <= AUTO_COMPACT_MAX_TOKENS:
        return val
    return None


_PROTECTED_CHILD_ENV_KEYS = frozenset((
    "AGY_CLI_DISABLE_AUTO_UPDATE",
    "AGY_CLI_AUTO_COMPACT_OVERRIDE",
))


def _is_protected_child_env_key(key: Any) -> bool:
    return str(key).strip().upper() in _PROTECTED_CHILD_ENV_KEYS


def _pop_env_key_variants(env: Dict[str, str], canonical_key: str, *, keep_canonical: bool = False) -> None:
    target = canonical_key.strip().upper()
    for k in list(env.keys()):
        if keep_canonical and k == canonical_key:
            continue
        if str(k).strip().upper() == target:
            env.pop(k, None)


def build_base_session_env(
    sec_ctx: SessionSecurityContext,
    *,
    scope_key: str,
    base_env: Optional[Dict[str, str]] = None,
    exec_plan: Optional[Dict[str, Any]] = None,
    apply_agy_auto_update: bool = False,
    origin_msg_id: int = 0,
    bot_chain: Optional[Sequence[str]] = None,
    mention_hop: int = 0,
    bot_handle: Optional[str] = None,
    chat_id: Optional[int] = None,
    thread_id: Optional[int] = None,
    outbox_dir: Optional[str] = None,
    host=None,
) -> Dict[str, str]:
    """Build hardened child-process environment shared by all Agent Drivers.

    Security-critical variables (`AGY_CLI_DISABLE_AUTO_UPDATE`,
    `AGY_CLI_AUTO_COMPACT_OVERRIDE`, bot isolation env, `AGY_BOT_BUS_ENABLE`,
    `AGY_RBAC_ROLE`, `AGY_TRUST_LEVEL`, `AGY_BOT_TEAM_ID`, `AGY_AGENT_ORIGIN`,
    and untrusted readonly-memory flags) are applied AFTER `exec_plan` so
    gateway/model overrides can never weaken isolation.
    """
    env = dict(os.environ if base_env is None else base_env)
    base_compact_override = env.get("AGY_CLI_AUTO_COMPACT_OVERRIDE")
    _pop_env_key_variants(env, "AGY_CLI_AUTO_COMPACT_OVERRIDE")
    _pop_env_key_variants(env, "AGY_CLI_DISABLE_AUTO_UPDATE", keep_canonical=True)

    if exec_plan is not None:
        apply_exec = _host_attr("_apply_exec_env", None, host=host)
        if callable(apply_exec):
            apply_exec(env, exec_plan)
        else:
            for k in [key for key in list(env.keys()) if key.startswith("AGY_LLM_GATEWAY_")]:
                env.pop(k, None)
            env_set = (exec_plan or {}).get("env_set") or {}
            if isinstance(env_set, dict):
                for k, v in env_set.items():
                    if _is_protected_child_env_key(k):
                        continue
                    env[str(k)] = str(v)
        if (not apply_agy_auto_update) or (exec_plan or {}).get("kind") != "gateway":
            for k in [key for key in list(env.keys()) if key.startswith("AGY_LLM_GATEWAY_")]:
                env.pop(k, None)

    _pop_env_key_variants(env, "AGY_CLI_AUTO_COMPACT_OVERRIDE")
    valid_compact_override = parse_auto_compact_override_env(base_compact_override)
    if valid_compact_override is not None:
        env["AGY_CLI_AUTO_COMPACT_OVERRIDE"] = str(valid_compact_override)

    if apply_agy_auto_update:
        _pop_env_key_variants(env, "AGY_CLI_DISABLE_AUTO_UPDATE", keep_canonical=True)
        apply_upd = _host_attr("_apply_agy_auto_update_env", None, host=host)
        if callable(apply_upd):
            apply_upd(env)
    else:
        _pop_env_key_variants(env, "AGY_CLI_DISABLE_AUTO_UPDATE")

    home = _host_attr("HOME", os.path.expanduser("~"), host=host)
    env["PATH"] = os.path.join(home, ".local/bin") + ":" + env.get("PATH", "")
    env.setdefault("HOME", home)

    if not outbox_dir and scope_key:
        scope_ob_fn = _host_attr("_outbox_dir_for_scope", None, host=host)
        if callable(scope_ob_fn):
            try:
                outbox_dir = scope_ob_fn(scope_key)
            except Exception:
                outbox_dir = None
    outbox = outbox_dir or _host_attr("BOT_OUTBOX_DIR", None, host=host)
    if outbox:
        env["AGY_OUTBOX_DIR"] = str(outbox)

    if chat_id is not None:
        origin_chat, origin_tid = int(chat_id or 0), thread_id
    else:
        parse_sk = _host_attr("parse_scope_key", None, host=host)
        if callable(parse_sk):
            origin_chat, origin_tid = parse_sk(scope_key)
        else:
            origin_chat, origin_tid = 0, None

    env["AGY_BOT_BUS_ENABLE"] = "1" if sec_ctx.bus_enable else "0"

    inject_iso = _host_attr("_inject_bot_isolation_env", None, host=host)
    handle_fn = _host_attr("_current_bot_handle", None, host=host)
    eff_handle = str(bot_handle) if bot_handle is not None else (handle_fn() if callable(handle_fn) else "")
    if callable(inject_iso):
        inject_iso(env, handle=eff_handle, role=sec_ctx.bus_role)
    elif eff_handle:
        env["AGY_BOT_HANDLE"] = eff_handle
    env["AGY_BOT_BUS_ROLE"] = sec_ctx.bus_role

    bot_inst_id = _host_attr("BOT_INSTANCE_ID", None, host=host)
    if bot_inst_id is not None:
        env["AGY_BOT_INSTANCE_ID"] = str(bot_inst_id)
    env["AGY_BOT_SCOPE_KEY"] = str(scope_key)
    env["AGY_BOT_CHAT_ID"] = str(origin_chat or 0)
    env["AGY_BOT_THREAD_ID"] = str(origin_tid) if origin_tid is not None else ""
    env["AGY_BOT_ORIGIN_MSG_ID"] = str(int(origin_msg_id or 0))
    env["AGY_BOT_CHAIN"] = ",".join(str(x) for x in (bot_chain or ()) if str(x).strip())
    env["AGY_BOT_MENTION_HOP"] = str(max(0, int(mention_hop or 0)))
    env["AGY_BOT_TEAM_ID"] = sec_ctx.team_id
    env["AGY_AGENT_ORIGIN"] = sec_ctx.agent_origin
    env["AGY_TRUST_LEVEL"] = sec_ctx.trust_level
    env["AGY_RBAC_ROLE"] = sec_ctx.rbac_role

    env.pop("AGY_TURN_TAINT_ONLY", None)
    if sec_ctx.untrusted:
        env["AGY_INTERNAL_OBSERVER"] = "1"
        env["AGY_UNTRUSTED_SESSION"] = "1"
        env["AGY_MEMORY_READONLY"] = "1"
        if sec_ctx.turn_taint_only:
            env["AGY_TURN_TAINT_ONLY"] = "1"
    else:
        env.pop("AGY_UNTRUSTED_SESSION", None)
        env.pop("AGY_MEMORY_READONLY", None)
        env.pop("AGY_INTERNAL_OBSERVER", None)

    return env


def _validate_non_agy_scalar_arg(value: Any, *, field_name: str, strip_outer: bool = False) -> str:
    """Reject flag/whitespace/control-character injection in model/effort scalars before driver spawn."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid {field_name} type: {type(value).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in {field_name}: {value!r}")
    if value == "":
        return ""
    check_val = value.strip() if strip_outer else value
    if strip_outer and not check_val:
        return ""
    if check_val.startswith("-"):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: {field_name} cannot start with '-': {value!r}")
    if any(ch.isspace() for ch in check_val):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: whitespace rejected in {field_name}: {value!r}")
    return check_val


def _validate_driver_security_handoff(
    target_driver: Any,
    driver_name: str,
    sec_ctx: SessionSecurityContext,
    *,
    exec_plan: Optional[Dict[str, Any]],
    bus_enable_explicit: bool,
    bus_role_explicit: bool,
    max_runtime_mode_explicit: bool,
    trust_level_explicit: bool,
    host=None,
    scope_key: str = "bus:oneshot",
) -> None:
    """Fail closed before spawn if `target_driver.spawn_session` would drop required security constraints."""
    spawn_fn = getattr(target_driver, "spawn_session", None)
    if not callable(spawn_fn):
        raise TypeError(f"Driver {driver_name!r} does not implement callable spawn_session()")
    try:
        sig = inspect.signature(spawn_fn)
    except (TypeError, ValueError):
        return
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return

    accepted = set(params.keys())
    has_sec_ctx = "sec_ctx" in accepted
    has_env = "env" in accepted
    missing: List[str] = []

    if sec_ctx.readonly and not ("readonly" in accepted or has_sec_ctx):
        missing.append("readonly")
    if sec_ctx.untrusted and not ("untrusted" in accepted or has_sec_ctx):
        missing.append("untrusted")
    desired_bus_fn = _host_attr("_desired_bus_enable", None, host=host)
    host_wants_bus = bool(desired_bus_fn(scope_key)) if callable(desired_bus_fn) else False
    if (bus_enable_explicit or (not sec_ctx.bus_enable and host_wants_bus)) and not (
        "bus_enable" in accepted or has_sec_ctx or has_env
    ):
        missing.append("bus_enable")
    if bus_role_explicit and not ("bus_role" in accepted or has_sec_ctx or has_env):
        missing.append("bus_role")
    if max_runtime_mode_explicit and not ("max_runtime_mode" in accepted or has_sec_ctx):
        missing.append("max_runtime_mode")
    if sec_ctx.team_id and not ("team_id" in accepted or has_sec_ctx or has_env):
        missing.append("team_id")
    if trust_level_explicit and not ("trust_level" in accepted or has_sec_ctx):
        missing.append("trust_level")
    if sec_ctx.agent_origin != "local_bus" and not ("agent_origin" in accepted or has_sec_ctx or has_env):
        missing.append("agent_origin")
    if isinstance(exec_plan, dict) and exec_plan.get("env_set") and not (
        "exec_plan" in accepted or has_env
    ):
        missing.append("exec_plan")

    if missing:
        raise ValueError(
            f"Driver {driver_name!r} does not support required security constraints ({', '.join(missing)})"
        )


_MISSING_ATTR = object()
_VALID_RUNTIME_MODES = frozenset({"safe", "auto"})
_VALID_RBAC_ROLES = frozenset({"readonly", "admin"})


def _require_bool_attr(val: Any, label: str) -> bool:
    if val is _MISSING_ATTR:
        raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: missing required {label}")
    if not isinstance(val, bool):
        raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: invalid {label} type {type(val).__name__}")
    return val


def _normalize_str_enum_attr(val: Any, allowed: Any, label: str) -> str:
    if val is _MISSING_ATTR:
        raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: missing required {label}")
    if not isinstance(val, str):
        raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: invalid {label} type {type(val).__name__}")
    norm = val.strip().lower()
    if norm not in allowed:
        raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: invalid {label} value {val!r}")
    return norm


def _verify_spawned_session_security(
    sess: Any,
    sec_ctx: SessionSecurityContext,
    *,
    scope_key: str,
    bus_enable_explicit: bool,
    bus_role_explicit: bool,
    max_runtime_mode_val: Optional[str] = None,
    max_runtime_mode_explicit: bool = False,
) -> None:
    """Verify spawned session enforces every applicable `sec_ctx` boundary before sending prompt (fail-closed)."""
    if sess is None:
        raise ValueError("SECURITY_DOWNGRADE_VIOLATION: spawned session is None")

    req_max_mode: Optional[str] = None
    if max_runtime_mode_val is not None and str(max_runtime_mode_val).strip():
        req_max_mode = "auto" if str(max_runtime_mode_val).strip().lower() == "auto" else "safe"
    req_trust = normalize_trust_level(sec_ctx.trust_level, default="readonly_guest")
    req_mode = _normalize_str_enum_attr(sec_ctx.effective_mode, _VALID_RUNTIME_MODES, "sec_ctx.effective_mode")
    req_rbac = _normalize_str_enum_attr(sec_ctx.rbac_role, _VALID_RBAC_ROLES, "sec_ctx.rbac_role")

    def _check_constraints(
        *,
        ro: Optional[bool],
        untr: Optional[bool],
        eff_mode: Optional[str],
        allow_skip: Optional[bool],
        rbac: Optional[str],
        bus_en: Optional[bool],
        bus_rl: Optional[str],
        trust: Optional[str],
        team: Optional[str],
        origin: Optional[str],
        max_mode: Optional[str],
        source: str,
    ) -> None:
        if ro is not None and sec_ctx.readonly and not ro:
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} relaxed readonly=True")
        if untr is not None and sec_ctx.untrusted and not untr:
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} relaxed untrusted=True")
        if ro is True and untr is False:
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} readonly=True requires untrusted=True")
        if eff_mode is not None:
            if req_mode == "safe" and eff_mode != "safe":
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} relaxed mode=safe")
            if req_max_mode == "safe" and eff_mode != "safe":
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} exceeded max_runtime_mode=safe")
        if max_mode is not None and req_max_mode == "safe" and max_mode != "safe":
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} relaxed max_runtime_mode=safe")
        if allow_skip is True:
            if not sec_ctx.allow_skip_permissions:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} enabled allow_skip_permissions")
            if ro is True or eff_mode == "safe":
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} allow_skip_permissions invalid in safe/readonly")
        if rbac is not None:
            if req_rbac == "readonly" and rbac != "readonly":
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} relaxed rbac_role=readonly")
            if ro is True and rbac != "readonly":
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} readonly=True requires rbac_role=readonly")
        if bus_en is not None:
            if (not sec_ctx.bus_enable) and bus_en:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} re-enabled bus_enable")
            if ro is True and bus_en:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} bus_enable invalid in readonly")
            if bus_enable_explicit and bus_en != bool(sec_ctx.bus_enable):
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} altered explicit bus_enable")
        if bus_rl is not None:
            if bus_role_explicit and bus_rl != sec_ctx.bus_role:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} altered explicit bus_role")
            if sec_ctx.bus_enable and bus_rl != sec_ctx.bus_role:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} altered bus_role while bus_enable=True")
        if trust is not None:
            if TRUST_ORDER[trust] > TRUST_ORDER[req_trust]:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} escalated trust_level")
            if (ro is True or sec_ctx.readonly) and trust != "readonly_guest":
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} readonly=True requires trust_level=readonly_guest")
            if (untr is True or sec_ctx.untrusted) and TRUST_ORDER[trust] > TRUST_ORDER["remote_untrusted"]:
                raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} untrusted=True escalated trust_level")
        if sec_ctx.team_id and team is not None and team != sec_ctx.team_id:
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} altered team_id")
        if origin is not None and sec_ctx.agent_origin and origin != sec_ctx.agent_origin:
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: {source} altered agent_origin")

    raw_sess_ctx = getattr(sess, "security_context", _MISSING_ATTR)
    has_valid_sec_ctx = False
    if raw_sess_ctx is not _MISSING_ATTR and raw_sess_ctx is not None:
        if not isinstance(raw_sess_ctx, SessionSecurityContext):
            raise ValueError(
                f"SECURITY_DOWNGRADE_VIOLATION: invalid security_context type {type(raw_sess_ctx).__name__}"
            )
        if not isinstance(raw_sess_ctx.bus_role, str):
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: security_context.bus_role must be str")
        if not isinstance(raw_sess_ctx.team_id, str):
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: security_context.team_id must be str")
        if not isinstance(raw_sess_ctx.agent_origin, str) or not raw_sess_ctx.agent_origin.strip():
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: security_context.agent_origin must be non-empty str")
        _check_constraints(
            ro=_require_bool_attr(raw_sess_ctx.readonly, "security_context.readonly"),
            untr=_require_bool_attr(raw_sess_ctx.untrusted, "security_context.untrusted"),
            eff_mode=_normalize_str_enum_attr(
                raw_sess_ctx.effective_mode, _VALID_RUNTIME_MODES, "security_context.effective_mode"
            ),
            allow_skip=_require_bool_attr(
                raw_sess_ctx.allow_skip_permissions, "security_context.allow_skip_permissions"
            ),
            rbac=_normalize_str_enum_attr(raw_sess_ctx.rbac_role, _VALID_RBAC_ROLES, "security_context.rbac_role"),
            bus_en=_require_bool_attr(raw_sess_ctx.bus_enable, "security_context.bus_enable"),
            bus_rl=raw_sess_ctx.bus_role,
            trust=_normalize_str_enum_attr(raw_sess_ctx.trust_level, TRUST_ORDER, "security_context.trust_level"),
            team=raw_sess_ctx.team_id,
            origin=raw_sess_ctx.agent_origin.strip().lower(),
            max_mode=None,
            source="spawned session",
        )
        has_valid_sec_ctx = True

    require_all = not has_valid_sec_ctx

    raw_ro = getattr(sess, "readonly", _MISSING_ATTR)
    ro_flat = _require_bool_attr(raw_ro, "session.readonly") if (require_all or raw_ro is not _MISSING_ATTR) else None

    raw_untr = getattr(sess, "untrusted", _MISSING_ATTR)
    untr_flat = _require_bool_attr(raw_untr, "session.untrusted") if (require_all or raw_untr is not _MISSING_ATTR) else None

    raw_eff_mode = getattr(sess, "effective_mode", _MISSING_ATTR)
    raw_mode = getattr(sess, "mode", _MISSING_ATTR)
    eff_mode_vals: List[str] = []
    if raw_eff_mode is not _MISSING_ATTR:
        eff_mode_vals.append(_normalize_str_enum_attr(raw_eff_mode, _VALID_RUNTIME_MODES, "session.effective_mode"))
    if raw_mode is not _MISSING_ATTR:
        eff_mode_vals.append(_normalize_str_enum_attr(raw_mode, _VALID_RUNTIME_MODES, "session.mode"))
    if len(eff_mode_vals) == 2 and eff_mode_vals[0] != eff_mode_vals[1]:
        raise ValueError("SECURITY_DOWNGRADE_VIOLATION: session.effective_mode conflicts with session.mode")
    if require_all and not eff_mode_vals:
        raise ValueError("SECURITY_DOWNGRADE_VIOLATION: missing required session.effective_mode/mode")
    eff_mode_flat = eff_mode_vals[0] if eff_mode_vals else None

    raw_allow_skip = getattr(sess, "allow_skip_permissions", _MISSING_ATTR)
    allow_skip_flat = (
        _require_bool_attr(raw_allow_skip, "session.allow_skip_permissions")
        if (require_all or raw_allow_skip is not _MISSING_ATTR)
        else None
    )

    raw_rbac = getattr(sess, "rbac_role", _MISSING_ATTR)
    rbac_flat = (
        _normalize_str_enum_attr(raw_rbac, _VALID_RBAC_ROLES, "session.rbac_role")
        if (require_all or raw_rbac is not _MISSING_ATTR)
        else None
    )

    raw_bus_en = getattr(sess, "bus_enable", _MISSING_ATTR)
    bus_en_flat = (
        _require_bool_attr(raw_bus_en, "session.bus_enable")
        if (require_all or raw_bus_en is not _MISSING_ATTR)
        else None
    )

    raw_bus_role = getattr(sess, "bus_role", _MISSING_ATTR)
    if raw_bus_role is _MISSING_ATTR:
        if require_all and (bus_role_explicit or sec_ctx.bus_enable):
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: missing required session.bus_role")
        bus_rl_flat = None
    else:
        if not isinstance(raw_bus_role, str) or (
            (bus_role_explicit or sec_ctx.bus_enable or bus_en_flat) and not raw_bus_role.strip()
        ):
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: invalid session.bus_role")
        bus_rl_flat = raw_bus_role

    raw_trust = getattr(sess, "trust_level", _MISSING_ATTR)
    trust_flat = (
        _normalize_str_enum_attr(raw_trust, TRUST_ORDER, "session.trust_level")
        if (require_all or raw_trust is not _MISSING_ATTR)
        else None
    )

    raw_max_mode = getattr(sess, "max_runtime_mode", _MISSING_ATTR)
    if raw_max_mode is _MISSING_ATTR:
        if require_all and max_runtime_mode_explicit:
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: missing required session.max_runtime_mode")
        max_mode_flat = None
    else:
        max_mode_flat = _normalize_str_enum_attr(raw_max_mode, _VALID_RUNTIME_MODES, "session.max_runtime_mode")

    raw_team = getattr(sess, "team_id", _MISSING_ATTR)
    if raw_team is _MISSING_ATTR:
        if require_all and sec_ctx.team_id:
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: missing required session.team_id")
        team_flat = None
    else:
        if not isinstance(raw_team, str):
            raise ValueError(f"SECURITY_DOWNGRADE_VIOLATION: invalid session.team_id type {type(raw_team).__name__}")
        team_flat = raw_team

    raw_origin = getattr(sess, "agent_origin", _MISSING_ATTR)
    if raw_origin is _MISSING_ATTR:
        if require_all and sec_ctx.agent_origin and sec_ctx.agent_origin != "local_bus":
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: missing required session.agent_origin")
        origin_flat = None
    else:
        if not isinstance(raw_origin, str) or not raw_origin.strip():
            raise ValueError("SECURITY_DOWNGRADE_VIOLATION: invalid session.agent_origin")
        origin_flat = raw_origin.strip().lower()

    _check_constraints(
        ro=ro_flat,
        untr=untr_flat,
        eff_mode=eff_mode_flat,
        allow_skip=allow_skip_flat,
        rbac=rbac_flat,
        bus_en=bus_en_flat,
        bus_rl=bus_rl_flat,
        trust=trust_flat,
        team=team_flat,
        origin=origin_flat,
        max_mode=max_mode_flat,
        source="session",
    )

    raw_scope = getattr(sess, "scope_key", _MISSING_ATTR)
    if raw_scope is not _MISSING_ATTR and raw_scope != scope_key:
        raise ValueError("SECURITY_DOWNGRADE_VIOLATION: session.scope_key altered")


def _extract_session_stderr_tail(sess: Any, maxlen: int = 60) -> "collections.deque[str]":
    """Collect a bounded `deque[str]` stderr snapshot from a session without assuming `.proc`."""
    tail = getattr(sess, "stderr_tail", None)
    if isinstance(tail, collections.deque):
        return collections.deque((str(line) for line in list(tail)[-maxlen:]), maxlen=maxlen)
    get_err = getattr(sess, "get_stderr_text", None)
    if callable(get_err):
        try:
            txt = str(get_err() or "")
        except Exception:
            txt = ""
        if txt:
            return collections.deque(txt.splitlines(keepends=True)[-maxlen:], maxlen=maxlen)
    return collections.deque(maxlen=maxlen)


def _run_driver_one_shot_session(
    prompt: str,
    *,
    target_driver: Any,
    driver_name: str,
    sec_ctx: SessionSecurityContext,
    model: Optional[str],
    effort: Optional[str],
    project: Optional[str],
    workdir: Optional[str],
    scope_key: str,
    resume_cid: str,
    is_worktree: bool,
    max_runtime_mode_val: Optional[str],
    bus_enable_explicit: bool,
    bus_role_explicit: bool,
    max_runtime_mode_explicit: bool,
    trust_level_explicit: bool,
    origin_msg_id: int,
    bot_chain: Optional[Sequence[str]],
    mention_hop: int,
    bot_handle: Optional[str],
    chat_id: Optional[int],
    thread_id: Optional[int],
    exec_plan: Optional[Dict[str, Any]],
    cancel_check: Optional[Callable[[], Optional[str]]],
    on_event: Optional[Callable[[Dict[str, Any]], None]],
    timeout_sec: Optional[float],
    term_timeout: float,
    host=None,
) -> Dict[str, Any]:
    """Execute a one-shot turn via a pluggable `AgentDriver.spawn_session()` implementation."""
    _validate_non_agy_scalar_arg(model, field_name="model", strip_outer=False)
    _validate_non_agy_scalar_arg(effort, field_name="effort", strip_outer=True)

    if exec_plan is None:
        resolve_exec = getattr(host, "_resolve_exec_target", None) if host is not None else None
        if callable(resolve_exec):
            exec_plan = resolve_exec(
                model,
                effort,
                **_filter_supported_kwargs(resolve_exec, {"driver": driver_name}),
            )
        else:
            _norm_drv = (
                "pi"
                if driver_name in ("pi", "pi_local")
                else ("codex" if driver_name in ("codex", "codex_local") else driver_name)
            )
            exec_plan = {
                "kind": _norm_drv,
                "cli_model": model,
                "cli_effort": effort,
                "env_set": {},
                "gateway_id": None,
                "upstream_model": model,
                "effort": effort,
                "signature": (
                    _norm_drv,
                    model or "",
                    effort or "",
                ),
            }

    spawn_model = exec_plan.get("cli_model") if (isinstance(exec_plan, dict) and "cli_model" in exec_plan) else model
    spawn_effort = exec_plan.get("cli_effort") if (isinstance(exec_plan, dict) and "cli_effort" in exec_plan) else effort
    _validate_non_agy_scalar_arg(spawn_model, field_name="cli_model", strip_outer=False)
    _validate_non_agy_scalar_arg(spawn_effort, field_name="cli_effort", strip_outer=True)

    _validate_driver_security_handoff(
        target_driver,
        driver_name,
        sec_ctx,
        exec_plan=exec_plan,
        bus_enable_explicit=bus_enable_explicit,
        bus_role_explicit=bus_role_explicit,
        max_runtime_mode_explicit=max_runtime_mode_explicit,
        trust_level_explicit=trust_level_explicit,
        host=host,
        scope_key=scope_key,
    )

    exec_workdir = workdir or _host_attr("WORKDIR", os.getcwd(), host=host)
    env = build_base_session_env(
        sec_ctx,
        scope_key=scope_key,
        exec_plan=exec_plan,
        apply_agy_auto_update=False,
        origin_msg_id=origin_msg_id,
        bot_chain=bot_chain,
        mention_hop=mention_hop,
        bot_handle=bot_handle,
        chat_id=chat_id,
        thread_id=thread_id,
        host=host,
    )

    if cancel_check is not None:
        pre_cancel = cancel_check()
        if pre_cancel:
            return {
                "proc": None,
                "returncode": None,
                "sec_ctx": sec_ctx,
                "cmd": [],
                "env": env,
                "proc_starttime": None,
                "result_ev": None,
                "step_buffers": {},
                "stderr_tail": collections.deque(maxlen=60),
                "aborted_reason": str(pre_cancel),
                "timed_out": False,
                "new_cid": resume_cid,
                "turn_tool_texts": [],
            }

    candidate_kw: Dict[str, Any] = {
        "project": project,
        "workdir": exec_workdir,
        "scope_key": scope_key,
        "readonly": sec_ctx.readonly,
        "untrusted": sec_ctx.untrusted,
        "is_worktree": bool(is_worktree),
        "trust_level": sec_ctx.trust_level,
        "team_id": sec_ctx.team_id,
        "agent_origin": sec_ctx.agent_origin,
        "max_runtime_mode": max_runtime_mode_val,
        "bus_role": sec_ctx.bus_role,
        "bus_enable": sec_ctx.bus_enable,
        "sec_ctx": sec_ctx,
        "exec_plan": exec_plan,
        "env": env,
        "origin_msg_id": origin_msg_id,
        "bot_chain": tuple(bot_chain) if bot_chain is not None else None,
        "mention_hop": mention_hop,
        "bot_handle": bot_handle,
        "chat_id": chat_id,
        "thread_id": thread_id,
        "host": host,
    }
    spawn_kw = _filter_supported_kwargs(target_driver.spawn_session, candidate_kw)

    step_buffers: Dict[Any, str] = {}
    turn_tool_texts: List[str] = []
    result_ev: Optional[Dict[str, Any]] = None
    aborted_reason = ""
    timed_out = False
    new_cid = resume_cid
    completed_cleanly = False
    sess = None
    stderr_tail: "collections.deque[str]" = collections.deque(maxlen=60)
    cmd_snapshot: List[str] = []
    env_snapshot: Dict[str, str] = dict(env)
    proc_obj = None
    proc_st = None
    rc_val: Optional[int] = None

    try:
        sess = target_driver.spawn_session(
            resume_cid or None,
            sec_ctx.effective_mode,
            spawn_model,
            spawn_effort,
            **spawn_kw,
        )
        _verify_spawned_session_security(
            sess,
            sec_ctx,
            scope_key=scope_key,
            bus_enable_explicit=bus_enable_explicit,
            bus_role_explicit=bus_role_explicit,
            max_runtime_mode_val=max_runtime_mode_val,
            max_runtime_mode_explicit=max_runtime_mode_explicit,
        )
        sess.send_user_prompt(prompt)

        deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec and float(timeout_sec) > 0 else None
        while True:
            if cancel_check is not None:
                c_reason = cancel_check()
                if c_reason:
                    aborted_reason = str(c_reason)
                    break
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    timed_out = True
                    aborted_reason = "timeout"
                    break
                poll_timeout = min(0.25, rem)
            else:
                poll_timeout = 0.25

            ev = sess.next_event(timeout=poll_timeout)
            if ev is None:
                continue
            if not isinstance(ev, dict):
                continue

            kind = ev.get("event")
            if kind == "__eof__":
                completed_cleanly = True
                break
            if kind == "init":
                cid = ev.get("conversation_id")
                if cid:
                    new_cid = cid
            elif kind == "step_update":
                su = ev.get("step_update") or {}
                st = su.get("step_type")
                sidx = su.get("step_index", 0)
                if st == "tool":
                    if su.get("state") == "ACTIVE":
                        tname = su.get("tool_name") or ""
                        tinfo = su.get("tool_info")
                        if tname or tinfo:
                            try:
                                turn_tool_texts.append(tname + " " + json.dumps(tinfo or {}, ensure_ascii=False)[:3000])
                            except Exception:
                                pass
                elif st == "agent_response":
                    delta = su.get("text_delta") or ""
                    if delta:
                        step_buffers[sidx] = step_buffers.get(sidx, "") + delta
            elif kind == "result":
                raw_res = ev.get("result")
                result_ev = raw_res if (isinstance(raw_res, dict) and raw_res) else ev
                rcid = result_ev.get("conversation_id")
                if rcid:
                    new_cid = rcid
                if on_event is not None:
                    on_event(ev)
                completed_cleanly = True
                break

            if on_event is not None:
                on_event(ev)
    finally:
        if sess is not None:
            close_fn = getattr(sess, "close", None)
            if callable(close_fn):
                close_kw = _filter_supported_kwargs(
                    close_fn,
                    {"force": not completed_cleanly, "term_timeout": term_timeout},
                )
                try:
                    close_fn(**close_kw)
                except Exception:
                    pass
            stderr_tail = _extract_session_stderr_tail(sess)
            cmd_snapshot = list(getattr(sess, "_last_cmd", []) or [])
            last_env = getattr(sess, "_last_env", None)
            if isinstance(last_env, dict):
                env_snapshot = dict(last_env)
            proc_obj = getattr(sess, "proc", None)
            proc_st = getattr(sess, "_proc_starttime", None)
            rc_val = get_session_exit_code(sess)

    return {
        "proc": proc_obj,
        "returncode": rc_val,
        "sec_ctx": sec_ctx,
        "cmd": cmd_snapshot,
        "env": env_snapshot,
        "proc_starttime": proc_st,
        "result_ev": result_ev,
        "step_buffers": step_buffers,
        "stderr_tail": stderr_tail,
        "aborted_reason": aborted_reason,
        "timed_out": timed_out,
        "new_cid": new_cid,
        "turn_tool_texts": turn_tool_texts,
    }


def run_one_shot_session(
    prompt: str,
    *,
    mode: Optional[str] = "safe",
    model: Optional[str] = None,
    effort: Optional[str] = None,
    project: Optional[str] = None,
    workdir: Optional[str] = None,
    scope_key: str = "bus:oneshot",
    resume_cid: str = "",
    readonly: bool = False,
    untrusted: bool = False,
    is_worktree: bool = False,
    trust_level: Optional[str] = None,
    team_id: str = "",
    agent_origin: str = "local_bus",
    max_runtime_mode: Optional[str] = None,
    bus_role: Optional[str] = None,
    bus_enable: Optional[bool] = None,
    origin_msg_id: int = 0,
    bot_chain: Optional[Sequence[str]] = None,
    mention_hop: int = 0,
    bot_handle: Optional[str] = None,
    chat_id: Optional[int] = None,
    thread_id: Optional[int] = None,
    exec_plan: Optional[Dict[str, Any]] = None,
    cancel_check: Optional[Callable[[], Optional[str]]] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    timeout_sec: Optional[float] = None,
    term_timeout: float = 2.0,
    driver: Optional[str] = None,
    registry: Optional["DriverRegistry"] = None,
    host=None,
) -> Dict[str, Any]:
    """Execute a hardened one-shot CLI turn through the shared driver security boundary.

    Enforces:
    - Unknown driver fail-closed validation via `DriverRegistry`.
    - `SessionSecurityContext` monotonic downgrade (`readonly` / `trust_level="readonly_guest"` force
      `effective_mode="safe"`, `allow_skip_permissions=False`, `bus_enable=False`, `rbac_role="readonly"`,
      and `untrusted=True`; non-readonly `untrusted` forces `trust_level <= "remote_untrusted"`,
      `bus_enable=False`, and readonly-memory/PreToolUse guardrail env vars without forcing `safe` mode).
    - `enforce_readonly_cli_args(cmd, sec_ctx)` prior to spawn.
    - `build_base_session_env(...)` with `AGY_CLI_DISABLE_AUTO_UPDATE` (for `agy`), bot isolation, and trust/team vars.
    - PID-reuse-safe `_kill_process_tree(pid, ..., expected_root_starttime=...)` on cancel/timeout.
    """
    h = _resolve_host(host)
    reg = registry if registry is not None else default_registry
    resolved_driver_name = reg.resolve_driver_name(driver)
    target_driver = reg.get_driver(resolved_driver_name)
    use_agy_cli = (resolved_driver_name == "agy") and isinstance(target_driver, AgyDriver)

    eff_ro = bool(readonly)
    eff_untr = bool(untrusted) or eff_ro
    eff_bus_enable = False if (eff_ro or eff_untr) else bus_enable
    eff_max_mode = "safe" if eff_ro else max_runtime_mode

    sec_ctx = build_session_security_context(
        mode,
        scope_key=scope_key,
        readonly=eff_ro,
        untrusted=eff_untr,
        bus_role=bus_role,
        bus_enable=eff_bus_enable,
        trust_level=trust_level,
        team_id=team_id,
        agent_origin=agent_origin,
        max_runtime_mode=eff_max_mode,
        host=h,
    )

    if not use_agy_cli:
        return _run_driver_one_shot_session(
            prompt,
            target_driver=target_driver,
            driver_name=resolved_driver_name,
            sec_ctx=sec_ctx,
            model=model,
            effort=effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            resume_cid=resume_cid,
            is_worktree=is_worktree,
            max_runtime_mode_val=eff_max_mode,
            bus_enable_explicit=(bus_enable is not None),
            bus_role_explicit=(bus_role is not None),
            max_runtime_mode_explicit=(max_runtime_mode is not None),
            trust_level_explicit=(trust_level is not None),
            origin_msg_id=origin_msg_id,
            bot_chain=bot_chain,
            mention_hop=mention_hop,
            bot_handle=bot_handle,
            chat_id=chat_id,
            thread_id=thread_id,
            exec_plan=exec_plan,
            cancel_check=cancel_check,
            on_event=on_event,
            timeout_sec=timeout_sec,
            term_timeout=term_timeout,
            host=h,
        )

    if exec_plan is None:
        resolve_exec = getattr(h, "_resolve_exec_target", None) if h is not None else None
        if callable(resolve_exec):
            exec_plan = resolve_exec(model, effort, **_filter_supported_kwargs(resolve_exec, {"driver": "agy"}))
        else:
            exec_plan = {
                "kind": "native",
                "cli_model": model,
                "cli_effort": effort,
                "env_set": {},
                "gateway_id": None,
                "upstream_model": None,
                "effort": effort,
                "signature": ("native", model or "", effort or ""),
            }

    cli_model = exec_plan.get("cli_model")
    cli_effort = exec_plan.get("cli_effort")
    agy_bin = _host_attr("AGY_BIN", os.path.join(os.path.expanduser("~"), ".local/bin/agy"), host=h)
    print_timeout = _host_attr("PRINT_TIMEOUT", "30m", host=h)
    exec_workdir = workdir or _host_attr("WORKDIR", os.getcwd(), host=h)

    cmd: List[str] = [
        agy_bin,
        "--input-format", "text",
        "--output-format", "stream-json",
        "--print-timeout", print_timeout,
    ]
    if sec_ctx.allow_skip_permissions:
        cmd.append("--dangerously-skip-permissions")
    if cli_model:
        cmd += ["--model", cli_model]
    if cli_effort:
        cmd += ["--effort", cli_effort]
    if project and not is_worktree:
        cmd += ["--project", project]
    if resume_cid:
        cmd += ["--conversation", resume_cid]
    cmd += ["-p", prompt]
    cmd = enforce_readonly_cli_args(cmd, sec_ctx)

    env = build_base_session_env(
        sec_ctx,
        scope_key=scope_key,
        exec_plan=exec_plan,
        apply_agy_auto_update=True,
        origin_msg_id=origin_msg_id,
        bot_chain=bot_chain,
        mention_hop=mention_hop,
        bot_handle=bot_handle,
        chat_id=chat_id,
        thread_id=thread_id,
        host=h,
    )

    subproc_mod = getattr(h, "subprocess", subprocess) if h is not None else subprocess
    thread_mod = getattr(h, "threading", threading) if h is not None else threading
    read_st = getattr(h, "_read_proc_starttime", _read_proc_starttime) if h is not None else _read_proc_starttime
    kill_tree = getattr(h, "_kill_process_tree", _kill_process_tree) if h is not None else _kill_process_tree

    proc = subproc_mod.Popen(
        cmd,
        cwd=exec_workdir,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=env,
        start_new_session=True,
    )
    proc_pid = getattr(proc, "pid", None)
    proc_starttime = read_st(proc_pid) if proc_pid is not None else None
    ev_q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
    stderr_tail: "collections.deque[str]" = collections.deque(maxlen=60)

    def _read_out() -> None:
        stream = getattr(proc, "stdout", None)
        try:
            if stream is not None:
                for line in stream:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        ev_q.put(json.loads(s))
                    except Exception:
                        pass
        finally:
            ev_q.put({"event": "__eof__"})

    def _read_err() -> None:
        stream = getattr(proc, "stderr", None)
        try:
            if stream is not None:
                for line in stream:
                    stderr_tail.append(line)
        except Exception:
            pass

    thread_mod.Thread(target=_read_out, daemon=True).start()
    thread_mod.Thread(target=_read_err, daemon=True).start()

    step_buffers: Dict[Any, str] = {}
    turn_tool_texts: List[str] = []
    result_ev: Optional[Dict[str, Any]] = None
    aborted_reason = ""
    timed_out = False
    new_cid = resume_cid
    deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec and float(timeout_sec) > 0 else None

    def _terminate_tree() -> None:
        if proc_pid is not None:
            kill_tree(
                proc_pid,
                term_timeout=term_timeout,
                proc=proc,
                expected_root_starttime=proc_starttime or "__unavailable__",
            )

    while True:
        if cancel_check is not None:
            c_reason = cancel_check()
            if c_reason:
                aborted_reason = str(c_reason)
                _terminate_tree()
                break
        if deadline is not None and time.monotonic() >= deadline:
            timed_out = True
            aborted_reason = "timeout"
            _terminate_tree()
            break
        try:
            ev = ev_q.get(timeout=0.25)
        except queue.Empty:
            continue

        kind = ev.get("event")
        if kind == "__eof__":
            break
        if kind == "init":
            cid = ev.get("conversation_id")
            if cid:
                new_cid = cid
        elif kind == "step_update":
            su = ev.get("step_update") or {}
            st = su.get("step_type")
            sidx = su.get("step_index", 0)
            if st == "tool":
                if su.get("state") == "ACTIVE":
                    tname = su.get("tool_name") or ""
                    tinfo = su.get("tool_info")
                    if tname or tinfo:
                        try:
                            turn_tool_texts.append(tname + " " + json.dumps(tinfo or {}, ensure_ascii=False)[:3000])
                        except Exception:
                            pass
            elif st == "agent_response":
                delta = su.get("text_delta") or ""
                if delta:
                    step_buffers[sidx] = step_buffers.get(sidx, "") + delta
        elif kind == "result":
            result_ev = ev.get("result") or ev
            if on_event is not None:
                on_event(ev)
            break

        if on_event is not None:
            on_event(ev)

    try:
        proc.wait(timeout=5)
    except Exception:
        pass

    return {
        "proc": proc,
        "returncode": getattr(proc, "returncode", None),
        "sec_ctx": sec_ctx,
        "cmd": cmd,
        "env": env,
        "proc_starttime": proc_starttime,
        "result_ev": result_ev,
        "step_buffers": step_buffers,
        "stderr_tail": stderr_tail,
        "aborted_reason": aborted_reason,
        "timed_out": timed_out,
        "new_cid": new_cid,
        "turn_tool_texts": turn_tool_texts,
    }


# ---------------------------------------------------------------- Abstract Session & Protocol Helpers
class AgentSession(ABC):
    """Abstract persistent session protocol shared by `AgySession` and future pluggable drivers."""

    driver_name: str = "generic"
    capabilities: DriverCapabilities = DriverCapabilities(engine_name="generic")

    def _init_common_state(
        self,
        conv: Optional[str],
        mode: Optional[str],
        model: Optional[str],
        effort: Optional[str],
        *,
        project: Optional[str] = None,
        workdir: Optional[str] = None,
        scope_key: Optional[str] = None,
        readonly: bool = False,
        untrusted: bool = False,
        is_worktree: bool = False,
        trust_level: Optional[str] = None,
        team_id: str = "",
        agent_origin: Optional[str] = None,
        max_runtime_mode: Optional[str] = None,
        bus_role: Optional[str] = None,
        bus_enable: Optional[bool] = None,
        turn_taint_only: bool = False,
        driver_name: Optional[str] = None,
        capabilities: Optional[DriverCapabilities] = None,
        exec_signature: Any = None,
        sec_ctx: Optional[SessionSecurityContext] = None,
        host=None,
    ) -> SessionSecurityContext:
        self._host = host
        if driver_name is not None:
            self.driver_name = str(driver_name).strip().lower()
        if capabilities is not None:
            self.capabilities = capabilities

        primary_sk = _host_attr("PRIMARY_SCOPE_KEY", "default", host=host)
        default_wdir = _host_attr("WORKDIR", os.getcwd(), host=host)
        self.scope_key = scope_key or primary_sk

        eff_ro = bool(readonly) or (bool(sec_ctx.readonly) if sec_ctx is not None else False)
        eff_untr = bool(untrusted) or eff_ro or (bool(sec_ctx.untrusted) if sec_ctx is not None else False)
        eff_taint_only = bool(turn_taint_only) or (bool(sec_ctx.turn_taint_only) if sec_ctx is not None else False)
        eff_team_id = validate_team_id(team_id or (sec_ctx.team_id if sec_ctx is not None else ""))

        if sec_ctx is not None and trust_level is not None:
            eff_trust: Optional[str] = min_trust_level(sec_ctx.trust_level, trust_level)
        elif trust_level is not None:
            eff_trust = trust_level
        elif sec_ctx is not None:
            eff_trust = sec_ctx.trust_level
        else:
            eff_trust = None

        if sec_ctx is not None and sec_ctx.agent_origin.startswith("remote"):
            eff_origin = sec_ctx.agent_origin
        elif agent_origin is not None:
            eff_origin = agent_origin
        elif sec_ctx is not None:
            eff_origin = sec_ctx.agent_origin
        else:
            eff_origin = "local_bus"

        if eff_ro:
            eff_max_mode: Optional[str] = "safe"
        elif sec_ctx is not None and max_runtime_mode:
            eff_max_mode = min_runtime_mode(sec_ctx.effective_mode, max_runtime_mode, default="safe")
        elif max_runtime_mode:
            eff_max_mode = max_runtime_mode
        elif sec_ctx is not None:
            eff_max_mode = sec_ctx.effective_mode
        else:
            eff_max_mode = None

        eff_bus_role = bus_role if bus_role is not None else (sec_ctx.bus_role if sec_ctx is not None else None)
        if eff_ro:
            eff_bus_enable: Optional[bool] = False
        elif sec_ctx is not None and bus_enable is not None:
            eff_bus_enable = bool(sec_ctx.bus_enable) and bool(bus_enable)
        elif bus_enable is not None:
            eff_bus_enable = bool(bus_enable)
        elif sec_ctx is not None:
            eff_bus_enable = bool(sec_ctx.bus_enable)
        else:
            eff_bus_enable = None

        computed_ctx = build_session_security_context(
            mode,
            scope_key=self.scope_key,
            readonly=eff_ro,
            untrusted=eff_untr,
            bus_role=eff_bus_role,
            bus_enable=eff_bus_enable,
            trust_level=eff_trust,
            team_id=eff_team_id,
            agent_origin=eff_origin,
            max_runtime_mode=eff_max_mode,
            turn_taint_only=eff_taint_only,
            host=host,
        )
        self.security_context = computed_ctx
        self.cid = conv
        self.readonly = computed_ctx.readonly
        self.untrusted = computed_ctx.untrusted
        self.trust_level = computed_ctx.trust_level
        self.team_id = computed_ctx.team_id
        self.agent_origin = computed_ctx.agent_origin
        self.turn_taint_only = computed_ctx.turn_taint_only
        self.mode = computed_ctx.effective_mode if (self.readonly or eff_max_mode or mode is not None) else mode
        self.model = model
        self.effort = effort
        self.project = project
        self.workdir = workdir or default_wdir
        self.is_worktree = bool(is_worktree)
        self.bus_role = computed_ctx.bus_role
        self.bus_enable = computed_ctx.bus_enable
        self.spawned_at = time.time()
        self.last_used = self.spawned_at
        self._pushback = collections.deque()

        if exec_signature is not None:
            self._exec_signature = exec_signature
        else:
            sig_fn = _host_attr("_compute_exec_signature", None, host=host)
            if callable(sig_fn):
                self._exec_signature = sig_fn(
                    model, effort, **_filter_supported_kwargs(sig_fn, {"driver": self.driver_name})
                )
            else:
                self._exec_signature = (self.driver_name, model or "", effort or "")
        return computed_ctx

    @property
    def exit_code(self) -> Optional[int]:
        """Return process/session exit code if terminated, else None."""
        return None

    def was_terminated_by_signal(self) -> bool:
        """Return True if the session exited due to SIGTERM/SIGINT."""
        return self.exit_code in SIGNAL_TERMINATION_EXIT_CODES

    @abstractmethod
    def is_alive(self) -> bool:
        """Return True if the underlying session can still accept prompts and produce events."""

    def matches(
        self,
        conv,
        mode,
        model,
        effort,
        project=None,
        workdir=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
        driver_name=None,
        trust_level=None,
        agent_origin=None,
        turn_taint_only=False,
    ) -> bool:
        """Strict warm-session reuse predicate covering liveness, driver identity, trust boundary, and context."""
        if not self.is_alive():
            return False
        if driver_name is not None and (
            str(getattr(self, "driver_name", "agy")).strip().lower() != str(driver_name).strip().lower()
        ):
            return False
        clean_origin = str(agent_origin or "local_bus").strip().lower() or "local_bus"
        is_remote_origin = clean_origin.startswith("remote")
        ro = bool(readonly)
        eff_turn_taint_only = bool(turn_taint_only) and (not ro) and (not is_remote_origin)
        untr = bool(untrusted) or ro or is_remote_origin or eff_turn_taint_only
        default_trust = "readonly_guest" if ro else ("remote_untrusted" if untr else "local_admin")
        eff_trust = normalize_trust_level(trust_level, default=default_trust)
        if ro:
            eff_trust = min_trust_level(eff_trust, "readonly_guest")
        if untr or is_remote_origin:
            eff_trust = min_trust_level(eff_trust, "remote_untrusted")
        if eff_trust == "readonly_guest":
            ro = True
            untr = True
            eff_turn_taint_only = False
        if TRUST_ORDER[eff_trust] <= TRUST_ORDER["remote_untrusted"]:
            untr = True

        if getattr(self, "readonly", False) != ro:
            return False
        if getattr(self, "untrusted", False) != untr:
            return False
        if hasattr(self, "trust_level") and getattr(self, "trust_level", None) != eff_trust:
            return False
        if hasattr(self, "agent_origin") and getattr(self, "agent_origin", None) != clean_origin:
            return False
        if bool(getattr(self, "turn_taint_only", False)) != eff_turn_taint_only:
            return False
        if bool(getattr(self, "is_worktree", False)) != bool(is_worktree):
            return False

        h = _resolve_host(getattr(self, "_host", None))
        eff_mode = "safe" if self.readonly else mode

        desired_bus_fn = getattr(h, "_desired_bus_enable", None) if h is not None else None
        if self.readonly:
            expected_bus = False
        elif callable(desired_bus_fn):
            expected_bus = bool(desired_bus_fn(self.scope_key))
        else:
            expected_bus = bool(getattr(self, "bus_enable", False))
        if getattr(self, "bus_enable", False) != expected_bus:
            return False

        role_fn = getattr(h, "_current_bot_role", None) if h is not None else None
        if callable(role_fn):
            grp_fn = getattr(h, "_group_chat_id_from_scope", None) if h is not None else None
            grp_cid = grp_fn(self.scope_key) if callable(grp_fn) else None
            role_kw = _filter_supported_kwargs(role_fn, {"chat_id": grp_cid}) if grp_cid is not None else {}
            if getattr(self, "bus_role", None) != role_fn(**role_kw):
                return False

        if self.mode != eff_mode or self.model != model or self.effort != effort:
            return False

        sig_fn = getattr(h, "_compute_exec_signature", None) if h is not None else None
        if callable(sig_fn):
            expected_signature = sig_fn(
                model, effort, **_filter_supported_kwargs(sig_fn, {"driver": self.driver_name})
            )
            if getattr(self, "_exec_signature", None) != expected_signature:
                return False

        default_wdir = getattr(h, "WORKDIR", self.workdir) if h is not None else self.workdir
        if self.project != project or self.workdir != (workdir or default_wdir):
            return False
        return self.cid == conv

    @abstractmethod
    def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
        """Deliver a user turn prompt to the running session."""

    @abstractmethod
    def next_event(self, timeout: float = 0.25) -> Optional[Dict[str, Any]]:
        """Return next normalized event dict, or None on timeout."""

    def peek_immediate_result(self, timeout: float = 0.065):
        """Wait up to 65ms after `agent_response` DONE to see if `result` follows immediately.

        Returns `(result_dict, None)` if turn finished, or `(None, reason)` if intermediate step.
        """
        deadline = time.time() + timeout
        while True:
            rem = max(0.0, deadline - time.time())
            ev = self.next_event(timeout=rem)
            if ev is None:
                return None, "waiting"
            kind = ev.get("event")
            if kind == "result":
                return (ev.get("result") or ev), None
            if kind == "init":
                continue
            self._pushback.append(ev)
            return None, "more_steps"

    def get_stderr_text(self) -> str:
        """Return diagnostic stderr tail for error reporting."""
        return ""

    @abstractmethod
    def close(self, force: bool = False, term_timeout: Optional[float] = None) -> None:
        """Terminate and release all resources held by this session."""


def get_session_exit_code(sess: Any) -> Optional[int]:
    """Protocol-safe exit code accessor (prefers `sess.exit_code`; legacy mock fallback)."""
    if sess is None:
        return None
    if hasattr(sess, "exit_code"):
        return sess.exit_code
    proc = getattr(sess, "proc", None)
    return getattr(proc, "returncode", None) if proc is not None else None


def session_was_terminated_by_signal(sess: Any) -> bool:
    """Protocol-safe signal-termination check (prefers `sess.was_terminated_by_signal()`)."""
    if sess is None:
        return False
    fn = getattr(sess, "was_terminated_by_signal", None)
    if callable(fn):
        return bool(fn())
    return get_session_exit_code(sess) in SIGNAL_TERMINATION_EXIT_CODES


# ---------------------------------------------------------------- Built-in AgySession Implementation
class AgySession(AgentSession):
    """Manages a warm persistent `agy --input-format stream-json --output-format stream-json` process
    with non-blocking stdout event queue for instant cancellation & 60ms result lookahead.
    """

    driver_name: str = "agy"
    capabilities: DriverCapabilities = AGY_CAPABILITIES
    _eof_fallback_lock = threading.Lock()

    def __init__(
        self,
        conv,
        mode,
        model,
        effort,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
        trust_level=None,
        agent_origin=None,
        turn_taint_only=False,
        *,
        host=None,
    ):
        h = _resolve_host(host)
        resolve_exec = getattr(h, "_resolve_exec_target", None) if h is not None else None
        if callable(resolve_exec):
            exec_plan = resolve_exec(model, effort, **_filter_supported_kwargs(resolve_exec, {"driver": "agy"}))
        else:
            exec_plan = {
                "kind": "native",
                "cli_model": model,
                "cli_effort": effort,
                "env_set": {},
                "gateway_id": None,
                "upstream_model": None,
                "effort": effort,
                "signature": ("native", model or "", effort or ""),
            }

        sec_ctx = self._init_common_state(
            conv,
            mode,
            model,
            effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=readonly,
            untrusted=untrusted,
            is_worktree=is_worktree,
            trust_level=trust_level,
            agent_origin=agent_origin,
            turn_taint_only=turn_taint_only,
            driver_name="agy",
            capabilities=AGY_CAPABILITIES,
            exec_signature=exec_plan["signature"],
            host=host,
        )
        self.stderr_tail = collections.deque(maxlen=80)
        self.event_q = queue.Queue()
        self.eof_reached = False

        self._route_kind = exec_plan["kind"]
        self._gateway_id = exec_plan["gateway_id"]
        self._upstream_model = exec_plan["upstream_model"]
        cli_model = exec_plan["cli_model"]
        cli_effort = exec_plan["cli_effort"]

        agy_bin = _host_attr("AGY_BIN", os.path.join(os.path.expanduser("~"), ".local/bin/agy"), host=h)
        print_timeout = _host_attr("PRINT_TIMEOUT", "30m", host=h)

        cmd = [
            agy_bin,
            "--input-format", "stream-json",
            "--output-format", "stream-json",
            "--print-timeout", print_timeout,
        ]
        if sec_ctx.allow_skip_permissions:
            cmd.append("--dangerously-skip-permissions")
        if self.project and not self.is_worktree:
            cmd += ["--project", self.project]
        if cli_model:
            cmd += ["--model", cli_model]
        if cli_effort:
            cmd += ["--effort", cli_effort]
        if conv:
            cmd += ["--conversation", conv]
        cmd += ["-p", ""]
        cmd = enforce_readonly_cli_args(cmd, sec_ctx)

        env = build_base_session_env(
            sec_ctx,
            scope_key=self.scope_key,
            exec_plan=exec_plan,
            apply_agy_auto_update=True,
            host=h,
        )

        _host_log(
            "Spawning persistent AgySession (conv=%s, project=%s, cwd=%s, model=%s, effort=%s, route=%s, mode=%s, bus=%s, ro=%s, untrusted=%s)"
            % (
                (conv or "new")[:8],
                self.project or "default",
                self.workdir,
                model or "default",
                effort or "default",
                f"gw:{self._gateway_id}" if self._gateway_id else "native",
                self.mode,
                self.bus_enable,
                self.readonly,
                self.untrusted,
            ),
            host=h,
        )
        self._close_lock = threading.Lock()
        self._closed = False
        self._eof_lock = threading.Lock()
        self._eof_emitted = False

        subproc_mod = getattr(h, "subprocess", subprocess) if h is not None else subprocess
        thread_mod = getattr(h, "threading", threading) if h is not None else threading
        self.proc = subproc_mod.Popen(
            cmd,
            cwd=self.workdir,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
            start_new_session=True,
        )
        _pid = getattr(self.proc, "pid", None)
        read_st = getattr(h, "_read_proc_starttime", _read_proc_starttime) if h is not None else _read_proc_starttime
        self._proc_starttime = read_st(_pid) if _pid is not None else None
        self._stdout_thread = thread_mod.Thread(target=self._drain_stdout, daemon=True)
        self._stderr_thread = thread_mod.Thread(target=self._drain_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

    @property
    def exit_code(self) -> Optional[int]:
        return self.proc.returncode if self.proc is not None else None

    def _signal_eof(self):
        self.eof_reached = True
        eof_lock = getattr(self, "_eof_lock", None) or AgySession._eof_fallback_lock
        with eof_lock:
            if not getattr(self, "_eof_emitted", False):
                self._eof_emitted = True
                self.event_q.put({"event": "__eof__"})

    def _drain_stdout(self):
        p = self.proc
        stream = p.stdout if p is not None else None
        try:
            if stream is not None:
                for raw in stream:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        ev = json.loads(raw)
                    except Exception:
                        continue
                    if ev.get("event") == "init":
                        cid = ev.get("conversation_id")
                        if cid:
                            self.cid = cid
                    self.event_q.put(ev)
        except Exception:
            pass
        finally:
            if stream is not None:
                try:
                    if not getattr(stream, "closed", False):
                        stream.close()
                except Exception:
                    pass
            self._signal_eof()

    def _drain_stderr(self):
        p = self.proc
        stream = p.stderr if p is not None else None
        try:
            if stream is not None:
                for line in stream:
                    self.stderr_tail.append(line)
        except Exception:
            pass
        finally:
            if stream is not None:
                try:
                    if not getattr(stream, "closed", False):
                        stream.close()
                except Exception:
                    pass

    def next_event(self, timeout=0.25):
        """Return next parsed event dict, or None on timeout (never blocks cancellation)."""
        if self._pushback:
            return self._pushback.popleft()
        try:
            return self.event_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_stderr_text(self):
        return "".join(self.stderr_tail)[-1200:]

    def is_alive(self):
        return self.proc is not None and self.proc.poll() is None and not self.eof_reached

    def send_user_prompt(self, prompt, raw_slash=False):
        # Give freshly spawned `agy` ~200ms to finish OAuth file load (`server_oauth.go`) before first RPC
        since_spawn = time.time() - self.spawned_at
        if since_spawn < 0.22:
            time.sleep(0.22 - since_spawn)
        if raw_slash:
            safe_prompt = prompt
        else:
            safe_prompt = (" " + prompt) if prompt.lstrip().startswith("/") else prompt
        payload = json.dumps({"event": "user", "message": {"content": safe_prompt}}, ensure_ascii=False)
        self.proc.stdin.write(payload + "\n")
        self.proc.stdin.flush()
        self.last_used = time.time()

    def close(self, force=False, term_timeout=None):
        p = self.proc
        if p is None:
            return
        lock = getattr(self, "_close_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._close_lock = lock
        h = _resolve_host(getattr(self, "_host", None))
        kill_tree = getattr(h, "_kill_process_tree", _kill_process_tree) if h is not None else _kill_process_tree
        with lock:
            if getattr(self, "_closed", False):
                return
            try:
                try:
                    if p.stdin and not p.stdin.closed:
                        p.stdin.close()
                except Exception:
                    pass
                exited_cleanly = False
                if not force:
                    try:
                        p.wait(timeout=1.5)
                        exited_cleanly = True
                    except Exception:
                        exited_cleanly = False
                if p.poll() is None and (force or not exited_cleanly):
                    t_out = (1.5 if force else 2.0) if term_timeout is None else float(term_timeout)
                    _pid = getattr(p, "pid", None)
                    if _pid is not None:
                        kill_tree(
                            _pid,
                            term_timeout=t_out,
                            proc=p,
                            expected_root_starttime=getattr(self, "_proc_starttime", None),
                        )
                    else:
                        try:
                            p.terminate()
                        except Exception:
                            pass
                    try:
                        if p.poll() is None:
                            p.wait(timeout=1.0)
                    except Exception:
                        pass
            finally:
                stdout_th = getattr(self, "_stdout_thread", None)
                stderr_th = getattr(self, "_stderr_thread", None)
                for th in (stdout_th, stderr_th):
                    if th is not None and th.is_alive() and th is not threading.current_thread():
                        try:
                            th.join(timeout=0.5)
                        except Exception:
                            pass
                if p.stdin is not None:
                    try:
                        if not getattr(p.stdin, "closed", False):
                            p.stdin.close()
                    except Exception:
                        pass
                if p.stdout is not None and (stdout_th is None or not stdout_th.is_alive()):
                    try:
                        if not getattr(p.stdout, "closed", False):
                            p.stdout.close()
                    except Exception:
                        pass
                if p.stderr is not None and (stderr_th is None or not stderr_th.is_alive()):
                    try:
                        if not getattr(p.stderr, "closed", False):
                            p.stderr.close()
                    except Exception:
                        pass
                if stdout_th is not None and stdout_th.is_alive():
                    self._signal_eof()
                self._closed = True


# ---------------------------------------------------------------- AgentDriver ABC & Registry
class AgentDriver(ABC):
    """Pluggable Agent Driver interface responsible for spawning `AgentSession` instances."""

    name: str = ""
    capabilities: DriverCapabilities = DriverCapabilities(engine_name="generic")

    @abstractmethod
    def spawn_session(
        self,
        conv,
        mode,
        model,
        effort,
        *,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
    ) -> AgentSession:
        """Spawn a new persistent `AgentSession` adhering to `SessionSecurityContext` invariants."""


def _filter_supported_kwargs(callable_obj, extra_kw: Dict[str, Any]) -> Dict[str, Any]:
    """Return subset of `extra_kw` accepted by `callable_obj` (keeps legacy test mocks compatible)."""
    if not extra_kw:
        return {}
    target = callable_obj
    mock_se = getattr(callable_obj, "side_effect", None)
    if callable(mock_se) and not (isinstance(mock_se, type) and issubclass(mock_se, BaseException)):
        target = mock_se
    try:
        sig = inspect.signature(target)
    except (TypeError, ValueError):
        return dict(extra_kw)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(extra_kw)
    return {k: v for k, v in extra_kw.items() if k in params}


class AgyDriver(AgentDriver):
    """Default built-in driver for Antigravity CLI (`agy`).

    Resolves `host.AgySession` dynamically so existing unit tests that monkeypatch
    `mock.patch.object(bridge, "AgySession", ...)` continue to intercept session spawns.
    """

    name: str = "agy"
    capabilities: DriverCapabilities = AGY_CAPABILITIES

    def spawn_session(
        self,
        conv,
        mode,
        model,
        effort,
        *,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
        trust_level=None,
        agent_origin=None,
        turn_taint_only=False,
    ):
        h = _resolve_host()
        session_cls = getattr(h, "AgySession", AgySession) if h is not None else AgySession
        sess_kw = {
            "project": project,
            "workdir": workdir,
            "scope_key": scope_key,
            "readonly": readonly,
            "untrusted": untrusted,
        }
        if is_worktree:
            sess_kw["is_worktree"] = True
        opt_kw: Dict[str, Any] = {}
        if trust_level is not None:
            opt_kw["trust_level"] = trust_level
        if agent_origin is not None:
            opt_kw["agent_origin"] = agent_origin
        if turn_taint_only:
            opt_kw["turn_taint_only"] = True
        if opt_kw:
            if session_cls is AgySession or (isinstance(session_cls, type) and issubclass(session_cls, AgentSession)):
                sess_kw.update(opt_kw)
            else:
                sess_kw.update(_filter_supported_kwargs(session_cls, opt_kw))
        return session_cls(conv, mode, model, effort, **sess_kw)


class DriverRegistry:
    """Thread-safe, fail-closed registry of pluggable `AgentDriver` backends."""

    def __init__(self, *, register_builtin: bool = True):
        self._lock = threading.Lock()
        self._drivers: Dict[str, AgentDriver] = {}
        if register_builtin:
            self._drivers["agy"] = AgyDriver()
            self._register_builtin_external_drivers()
            self._register_builtin_pi_driver()
            self._register_builtin_codex_driver()

    def _register_builtin_external_drivers(self) -> None:
        """Lazily register built-in external agent drivers (`hermes_local`, `hermes_remote`, `http_external` + aliases)."""
        try:
            if __package__:
                from . import external_drivers as _ext_drv  # type: ignore
            else:
                import external_drivers as _ext_drv  # type: ignore
        except ImportError:
            return
        try:
            _ext_drv.register_external_drivers(self)
        except Exception:
            pass

    def _register_builtin_pi_driver(self) -> None:
        """Lazily register built-in native Pi RPC driver (`pi` and alias `pi_local`)."""
        try:
            if __package__:
                from . import pi_driver as _pi_drv  # type: ignore
            else:
                import pi_driver as _pi_drv  # type: ignore
        except ImportError:
            return
        try:
            _pi_drv.register_pi_driver(self)
        except Exception:
            pass

    def _register_builtin_codex_driver(self) -> None:
        """Lazily register built-in native Codex CLI app-server driver (`codex` and alias `codex_local`)."""
        try:
            if __package__:
                from . import codex_driver as _codex_drv  # type: ignore
            else:
                import codex_driver as _codex_drv  # type: ignore
        except ImportError:
            return
        try:
            _codex_drv.register_codex_driver(self)
        except Exception:
            pass

    @staticmethod
    def _normalize_name(name: Any) -> str:
        norm = str(name or "").strip().lower()
        if not norm:
            raise ValueError("Driver name must be a non-empty string")
        return norm

    def register_driver(self, name: str, driver: AgentDriver, *, overwrite: bool = False) -> AgentDriver:
        norm = self._normalize_name(name)
        if not isinstance(driver, AgentDriver) and not callable(getattr(driver, "spawn_session", None)):
            raise TypeError(f"driver must be an AgentDriver instance (got {type(driver).__name__})")
        with self._lock:
            if not overwrite and norm in self._drivers:
                raise ValueError(f"Agent driver already registered: {norm!r}")
            self._drivers[norm] = driver
        return driver

    def unregister_driver(self, name: str) -> Optional[AgentDriver]:
        norm = self._normalize_name(name)
        with self._lock:
            return self._drivers.pop(norm, None)

    def resolve_driver_name(self, explicit_name: Optional[str] = None) -> str:
        if explicit_name is not None:
            if not isinstance(explicit_name, str) or not explicit_name.strip():
                raise UnknownDriverError(
                    f"Invalid explicit agent driver name: {explicit_name!r} (must be a non-empty string)"
                )
            return explicit_name.strip().lower()
        raw_env = os.environ.get("AGY_AGENT_DRIVER")
        if raw_env is None or raw_env == "":
            return "agy"
        env_name = raw_env.strip().lower()
        if not env_name:
            raise UnknownDriverError(
                f"Invalid AGY_AGENT_DRIVER environment value: {raw_env!r} (whitespace-only)"
            )
        return env_name

    def get_driver(self, name: Optional[str] = None) -> AgentDriver:
        resolved = self.resolve_driver_name(name)
        with self._lock:
            drv = self._drivers.get(resolved)
            registered = sorted(self._drivers.keys())
        if drv is None:
            raise UnknownDriverError(
                f"Unknown agent driver {resolved!r}; registered drivers: {', '.join(registered) or '(none)'}"
            )
        return drv

    def list_drivers(self) -> List[str]:
        with self._lock:
            return sorted(self._drivers.keys())


default_registry = DriverRegistry(register_builtin=True)


def register_driver(name: str, driver: AgentDriver, *, overwrite: bool = False) -> AgentDriver:
    return default_registry.register_driver(name, driver, overwrite=overwrite)


def unregister_driver(name: str) -> Optional[AgentDriver]:
    return default_registry.unregister_driver(name)


def resolve_driver_name(explicit_name: Optional[str] = None) -> str:
    return default_registry.resolve_driver_name(explicit_name)


def get_driver(name: Optional[str] = None) -> AgentDriver:
    return default_registry.get_driver(name)


def list_drivers() -> List[str]:
    return default_registry.list_drivers()


# ---------------------------------------------------------------- Session Pool & Lifecycle Helpers
def close_session_async(sess, force=False):
    if sess is None:
        return
    threading.Thread(target=sess.close, kwargs={"force": force}, daemon=True).start()


def _is_host_scope_active(h, scope_key) -> bool:
    """Return True if `scope_key` is actively executing in any slot on `h` (multi-slot safe)."""
    if h is None or not scope_key:
        return False
    active_turns = getattr(h, "_active_turns", None)
    if isinstance(active_turns, dict) and active_turns:
        return scope_key in active_turns
    fn = getattr(h, "_is_scope_active_locked", None)
    if callable(fn):
        try:
            return bool(fn(scope_key))
        except Exception:
            pass
    return bool(getattr(h, "turn_running", False) and getattr(h, "turn_running_scope", None) == scope_key)


def invalidate_session(reason="", force=False, scope_key=None, *, host=None):
    """Recycle warm session(s) immediately if idle, or mark dirty to recycle right after active turn."""
    h = _resolve_host(host)
    if h is None:
        return
    to_close = []
    with h.session_lock:
        targets = [scope_key] if scope_key is not None else list(h._session_pool.keys())
        for sk in targets:
            if _is_host_scope_active(h, sk) and not force:
                h.session_dirty_scopes.add(sk)
                _host_log(
                    "Marked active session dirty (%s · scope=%s); will recycle after current turn" % (reason, sk),
                    host=h,
                )
            elif sk in h._session_pool:
                sess = h._session_pool.pop(sk, None)
                h.session_dirty_scopes.discard(sk)
                if sess is not None:
                    to_close.append(sess)
                    _host_log("Closing warm session (%s · scope=%s)" % (reason, sk), host=h)
    close_async = getattr(h, "close_session_async", close_session_async)
    for sess in to_close:
        close_async(sess, force=force)


def close_all_sessions_sync(*, host=None):
    h = _resolve_host(host)
    if h is None:
        return
    with h.session_lock:
        to_close = list(h._session_pool.values())
        h._session_pool.clear()
        h.session_dirty_scopes.clear()
    for sess in to_close:
        sess.close(force=False)


def idle_session_reaper(*, host=None):
    h = _resolve_host(host)
    if h is None:
        return
    while not getattr(h, "shutting_down", False):
        time.sleep(30)
        ttl = getattr(h, "IDLE_SESSION_TTL", 2700)
        if ttl <= 0:
            continue
        now = time.time()
        to_close = []
        with h.session_lock:
            for sk in list(h._session_pool.keys()):
                if _is_host_scope_active(h, sk):
                    continue
                sess = h._session_pool.get(sk)
                if sess is not None and (now - sess.last_used) > ttl:
                    h._session_pool.pop(sk, None)
                    to_close.append(sess)
                    _host_log(
                        "Idle session TTL (%ds) reached for scope=%s; closing warm agy process" % (ttl, sk),
                        host=h,
                    )
        for sess in to_close:
            sess.close(force=False)


def _acquire_session(
    scope_key,
    conv,
    mode,
    model,
    effort,
    project,
    workdir,
    force_new=False,
    readonly=False,
    untrusted=False,
    is_worktree=False,
    trust_level=None,
    agent_origin=None,
    turn_taint_only=False,
    *,
    driver=None,
    registry: Optional[DriverRegistry] = None,
    host=None,
):
    """Acquire a matching warm `AgentSession` from `host._session_pool`, or spawn via `DriverRegistry`."""
    h = _resolve_host(host)
    reg = registry if registry is not None else default_registry
    # Fail-closed BEFORE touching the warm session pool if an unknown driver name is requested.
    target_driver = reg.get_driver(driver)
    target_driver_name = getattr(target_driver, "name", None) or reg.resolve_driver_name(driver)

    primary_sk = getattr(h, "PRIMARY_SCOPE_KEY", "default") if h is not None else "default"
    skey = scope_key or primary_sk
    raw_max_warm = int(getattr(h, "MAX_WARM_SESSIONS", 4) or 4) if h is not None else 4
    raw_max_conc = int(getattr(h, "MAX_CONCURRENT_SCOPES", 1) or 1) if h is not None else 1
    max_warm = max(raw_max_warm, raw_max_conc)
    to_close = []
    same_conv_to_close = []

    if h is not None:
        with h.session_lock:
            existing = h._session_pool.get(skey)
            matches_kw = {"readonly": readonly, "untrusted": untrusted}
            if is_worktree:
                matches_kw["is_worktree"] = True
            same_driver = (
                existing is not None
                and str(getattr(existing, "driver_name", "agy")).strip().lower()
                == str(target_driver_name).strip().lower()
            )
            if same_driver and isinstance(existing, AgentSession):
                matches_kw["driver_name"] = target_driver_name
                matches_kw["trust_level"] = trust_level
                matches_kw["agent_origin"] = agent_origin
                matches_kw["turn_taint_only"] = turn_taint_only
            if not force_new and same_driver and existing.matches(
                conv, mode, model, effort, project, workdir, **matches_kw
            ):
                return existing, True
            if existing is not None:
                h._session_pool.pop(skey, None)
                if conv and existing.cid == conv:
                    same_conv_to_close.append(existing)
                else:
                    to_close.append(existing)
            if conv:
                for k, s in list(h._session_pool.items()):
                    if k != skey and s.cid == conv and not _is_host_scope_active(h, k):
                        h._session_pool.pop(k, None)
                        same_conv_to_close.append(s)
                        _host_log(
                            "Evicting duplicate warm session holding conv=%s from scope=%s" % (conv[:8], k),
                            host=h,
                        )
            while len(h._session_pool) >= max_warm:
                candidates = [
                    (s.last_used, k, s)
                    for k, s in h._session_pool.items()
                    if not _is_host_scope_active(h, k)
                ]
                if not candidates:
                    break
                candidates.sort(key=lambda x: x[0])
                _, evict_k, evict_s = candidates[0]
                h._session_pool.pop(evict_k, None)
                to_close.append(evict_s)
                _host_log("Warm session pool cap (%d) reached; evicting LRU scope=%s" % (max_warm, evict_k), host=h)

    # Synchronously close any evicted warm session holding the SAME conv BEFORE spawning the new process
    # so zero concurrent writers can exist for the same conversation_id.
    for old_same in same_conv_to_close:
        try:
            old_same.close(force=False)
        except Exception:
            pass

    spawn_kw: Dict[str, Any] = {
        "project": project,
        "workdir": workdir,
        "scope_key": skey,
        "readonly": readonly,
        "untrusted": untrusted,
        "is_worktree": is_worktree,
    }
    opt_spawn_kw: Dict[str, Any] = {}
    if trust_level is not None:
        opt_spawn_kw["trust_level"] = trust_level
    if agent_origin is not None:
        opt_spawn_kw["agent_origin"] = agent_origin
    if turn_taint_only:
        opt_spawn_kw["turn_taint_only"] = True
    if opt_spawn_kw:
        if isinstance(target_driver, AgyDriver):
            spawn_kw.update(opt_spawn_kw)
        else:
            spawn_kw.update(_filter_supported_kwargs(target_driver.spawn_session, opt_spawn_kw))
    sess = target_driver.spawn_session(conv, mode, model, effort, **spawn_kw)
    if h is not None:
        with h.session_lock:
            prev_raced = h._session_pool.get(skey)
            if prev_raced is not None and prev_raced is not sess:
                to_close.append(prev_raced)
            h._session_pool[skey] = sess
        close_async = getattr(h, "close_session_async", close_session_async)
    else:
        close_async = close_session_async
    for old in to_close:
        close_async(old, force=False)
    return sess, False
