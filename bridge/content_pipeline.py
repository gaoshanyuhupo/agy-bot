#!/usr/bin/env python3
"""Sandboxed State Machine, Lease Fencing & Artifact Store for `content-pipeline`.

Topic Visibility Policy:
- `content-pipeline` is shared among all authenticated, non-`readonly_guest`,
  non-revoked/disabled, non-peek-only trusted pipeline members (`local_admin`,
  `local_worker`, `remote_trusted`, and explicitly granted
  `capabilities.content_pipeline=true` members).
- Strictly FORBIDDEN to store private credentials, tokens, passwords, or
  personal secrets inside `content-pipeline`.
- Consistent visibility and authorization checks apply across `pipeline_list`,
  `pipeline_get`, `pipeline_claim`, `pipeline_submit_plan`, `pipeline_artifact`,
  and HTTP `PUT`/`GET` `/api/v1/pipeline/assets/*`.

Security Invariants (C1..C7):
- Root directory is configurable via `AGY_CONTENT_PIPELINE_DIR` (defaults to
  `~/agy-workspace/content-pipeline` without hardcoding host usernames).
- Strict `topic_id` regex `^[a-z0-9][a-z0-9_-]{1,63}$` and component-based
  subdirectory allowlist (`01-topic`, `02-plan`, `03-assets`, `04-web`,
  `04-video`, `05-qa`, `06-release`).
- All filesystem operations traverse via `dir_fd` with `O_NOFOLLOW` +
  `os.path.realpath` containment checks to defeat symlink escapes and TOCTOU
  directory-swap races.
- Cross-process `fcntl.flock` serializes lease claims, plan submissions,
  artifact writes, and streaming asset manifest updates.
- Crash-safe atomic plan commits write and `fsync` both `02-plan/web-plan.md`
  and `02-plan/yt-storyboard.json` before updating `topic.json` to `planned`.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

if __package__:
    from . import federation_registry  # type: ignore
else:
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import federation_registry  # type: ignore


TOPIC_VISIBILITY_POLICY = (
    "Shared among authenticated, non-readonly_guest, non-revoked/disabled, "
    "non-peek-only trusted pipeline members; private/credential assets are strictly forbidden."
)

TOPIC_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")

ALLOWED_SUBDIRS: Tuple[str, ...] = (
    "01-topic",
    "02-plan",
    "03-assets",
    "04-web",
    "04-video",
    "05-qa",
    "06-release",
)
ALLOWED_SUBDIRS_SET = frozenset(ALLOWED_SUBDIRS)

STREAM_UPLOAD_SUBDIRS = frozenset({"03-assets", "04-video"})
STREAM_ALLOWED_EXTENSIONS = frozenset(
    {
        ".mp4",
        ".mov",
        ".webm",
        ".png",
        ".jpg",
        ".webp",
        ".mp3",
        ".wav",
        ".srt",
        ".json",
        ".md",
    }
)

RESERVED_CONTROL_NAMES = frozenset(
    {
        "topic.json",
        "sync_state.json",
        "assets_manifest.json",
    }
)
PLAN_LOCKED_PATHS = frozenset(
    {
        "02-plan/web-plan.md",
        "02-plan/yt-storyboard.json",
    }
)

STAGES: Tuple[str, ...] = (
    "candidate",
    "approved_for_hark",
    "planning_in_progress",
    "planned",
    "producing",
    "qa",
    "awaiting_publish_approval",
    "approved_for_publish",
    "published",
)
STAGES_SET = frozenset(STAGES)
REMOTE_FORBIDDEN_TARGET_STAGES = frozenset(
    {
        "candidate",
        "approved_for_hark",
        "planned",
        "qa",
        "awaiting_publish_approval",
        "approved_for_publish",
        "published",
    }
)
CLAIM_ALLOWED_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "planning_in_progress": frozenset({"approved_for_hark", "planning_in_progress"}),
    "producing": frozenset({"planned", "producing"}),
}
VALID_ASSET_SOURCES = frozenset({"muse", "flow", "web"})

DEFAULT_LEASE_SEC = 1800
MIN_LEASE_SEC = 60
MAX_LEASE_SEC = 86400

MAX_TEXT_ARTIFACT_BYTES = 524_288  # 512 KiB
MAX_STREAM_ASSET_BYTES = 536_870_912  # 512 MiB
MAX_LIST_LIMIT = 500
DEFAULT_LIST_LIMIT = 100
DEFAULT_MAX_TOPIC_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
DEFAULT_MIN_FREE_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_JSON_CONTROL_BYTES = 4 * 1024 * 1024
STREAM_RESERVATIONS_FILE = ".stream_reservations.json"
DEFAULT_STREAM_RESERVATION_TTL_SEC = 3600

_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00|25)", re.IGNORECASE)


class PipelineError(Exception):
    """Structured error raised by `ContentPipeline` (never leaks host absolute paths)."""

    def __init__(self, http_status: int, error_code: str, message: str, *, rpc_code: int = -32000):
        super().__init__(str(message))
        self.http_status = int(http_status)
        self.error_code = str(error_code)
        self.message = str(message)
        self.rpc_code = int(rpc_code)


def default_pipeline_dir(env: Optional[Mapping[str, str]] = None) -> str:
    e = os.environ if env is None else env
    raw = str(e.get("AGY_CONTENT_PIPELINE_DIR") or "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    return os.path.join(os.path.expanduser("~"), "agy-workspace", "content-pipeline")


def check_pipeline_member_eligibility(auth: Mapping[str, Any]) -> Tuple[bool, str]:
    """Verify caller is an active, verified, full-scope member permitted to use `content-pipeline`."""
    if not isinstance(auth, Mapping) or not auth.get("authorized") or not auth.get("token_verified"):
        return False, "caller is not an active verified agent"
    scope = str(auth.get("token_scope") or "").strip().lower()
    if scope and scope != federation_registry.TOKEN_SCOPE_FULL:
        return False, f"token scope {scope!r} is not eligible for content-pipeline"
    agent = auth.get("agent")
    if not isinstance(agent, Mapping):
        return False, "missing registered agent record"
    if agent.get("revoked") or not agent.get("enabled", True):
        return False, "agent is revoked or disabled"
    trust = str(agent.get("trust_level") or "").strip().lower()
    if trust == "readonly_guest":
        return False, "readonly_guest is not permitted to access content-pipeline"
    caps = agent.get("capabilities") if isinstance(agent.get("capabilities"), Mapping) else {}
    explicit_cap = caps.get("content_pipeline")
    if trust in ("local_admin", "local_worker", "remote_trusted"):
        if explicit_cap is False:
            return False, "content_pipeline capability explicitly disabled"
        return True, ""
    if trust == "remote_untrusted":
        if explicit_cap is True:
            return True, ""
        return False, "remote_untrusted requires explicit content_pipeline capability"
    return False, f"trust_level {trust!r} is not eligible for content-pipeline"


def validate_topic_id(topic_id: Any) -> str:
    if not isinstance(topic_id, str) or not TOPIC_ID_RE.fullmatch(topic_id):
        raise PipelineError(
            400,
            "INVALID_TOPIC_ID",
            "topic_id must match ^[a-z0-9][a-z0-9_-]{1,63}$",
            rpc_code=-32602,
        )
    return topic_id


def validate_rel_path(
    rel_path: Any,
    *,
    allow_empty: bool = False,
    require_file: bool = True,
    allowed_subdirs: Iterable[str] = ALLOWED_SUBDIRS,
) -> Tuple[str, List[str]]:
    """Strictly validate a pipeline relative path using component checks (never prefix matching)."""
    if rel_path is None:
        rel_path = ""
    if not isinstance(rel_path, str):
        raise PipelineError(400, "INVALID_PATH", "rel_path must be a string", rpc_code=-32602)
    if "\x00" in rel_path or "\\" in rel_path or _ENCODED_TRAVERSAL_RE.search(rel_path):
        raise PipelineError(400, "INVALID_PATH", "Unsafe characters in rel_path", rpc_code=-32602)
    if any(ord(ch) < 32 for ch in rel_path):
        raise PipelineError(400, "INVALID_PATH", "Control characters are forbidden in rel_path", rpc_code=-32602)

    cleaned = rel_path.strip("/") if allow_empty and rel_path == "" else rel_path
    if not cleaned:
        if allow_empty:
            return "", []
        raise PipelineError(400, "INVALID_PATH", "rel_path cannot be empty", rpc_code=-32602)

    if cleaned.startswith("/") or cleaned.endswith("/"):
        raise PipelineError(400, "INVALID_PATH", "rel_path must be relative without leading or trailing slash", rpc_code=-32602)

    parts = cleaned.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise PipelineError(400, "INVALID_PATH", "Path traversal or empty segment rejected", rpc_code=-32602)
        if seg.startswith(".") or seg.endswith((".tmp", ".lock")) or seg in RESERVED_CONTROL_NAMES:
            raise PipelineError(403, "FORBIDDEN_PATH", f"Access to reserved or control file rejected: {seg}", rpc_code=-32003)

    allowed_set = frozenset(allowed_subdirs)
    if parts[0] not in allowed_set:
        if parts[0] in ALLOWED_SUBDIRS_SET:
            raise PipelineError(
                403,
                "SUBDIR_FORBIDDEN",
                f"Subdirectory {parts[0]!r} is not permitted for this operation",
                rpc_code=-32003,
            )
        raise PipelineError(
            403,
            "SUBDIR_FORBIDDEN",
            f"Subdirectory {parts[0]!r} is not in allowlist",
            rpc_code=-32003,
        )

    if require_file and len(parts) < 2:
        raise PipelineError(400, "INVALID_PATH", "rel_path must identify a file under an allowed subdirectory", rpc_code=-32602)

    return "/".join(parts), parts


def validate_plan_payload(web_plan_md: Any, yt_storyboard_json: Any) -> Tuple[str, Dict[str, Any], str]:
    """Validate `web_plan_md` and `yt_storyboard_json` schema and byte limits."""
    if not isinstance(web_plan_md, str) or not web_plan_md.strip():
        raise PipelineError(400, "INVALID_PLAN", "web_plan_md must be a non-empty string", rpc_code=-32602)
    if "\x00" in web_plan_md:
        raise PipelineError(400, "INVALID_PLAN", "web_plan_md must not contain NUL bytes", rpc_code=-32602)
    try:
        web_bytes = web_plan_md.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise PipelineError(400, "INVALID_PLAN", "web_plan_md must be valid UTF-8", rpc_code=-32602) from exc
    if len(web_bytes) > MAX_TEXT_ARTIFACT_BYTES:
        raise PipelineError(
            413,
            "PAYLOAD_TOO_LARGE",
            f"web_plan_md exceeds {MAX_TEXT_ARTIFACT_BYTES} bytes",
            rpc_code=-32602,
        )

    if isinstance(yt_storyboard_json, str):
        if "\x00" in yt_storyboard_json:
            raise PipelineError(400, "INVALID_STORYBOARD", "yt_storyboard_json must not contain NUL bytes", rpc_code=-32602)
        try:
            sb_raw_bytes = yt_storyboard_json.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise PipelineError(400, "INVALID_STORYBOARD", "yt_storyboard_json must be valid UTF-8", rpc_code=-32602) from exc
        if len(sb_raw_bytes) > MAX_TEXT_ARTIFACT_BYTES:
            raise PipelineError(
                413,
                "PAYLOAD_TOO_LARGE",
                f"yt_storyboard_json exceeds {MAX_TEXT_ARTIFACT_BYTES} bytes",
                rpc_code=-32602,
            )
        try:
            sb_obj = json.loads(yt_storyboard_json)
        except Exception as exc:
            raise PipelineError(400, "INVALID_STORYBOARD", f"yt_storyboard_json is not valid JSON: {exc}", rpc_code=-32602) from exc
    elif isinstance(yt_storyboard_json, dict):
        sb_obj = copy.deepcopy(yt_storyboard_json)
    else:
        raise PipelineError(
            400,
            "INVALID_STORYBOARD",
            "yt_storyboard_json must be a JSON object or JSON string",
            rpc_code=-32602,
        )

    if not isinstance(sb_obj, dict):
        raise PipelineError(400, "INVALID_STORYBOARD", "yt_storyboard_json must decode to an object", rpc_code=-32602)

    title = sb_obj.get("title")
    if not isinstance(title, str) or not title.strip():
        raise PipelineError(400, "INVALID_STORYBOARD", "storyboard.title must be a non-empty string", rpc_code=-32602)

    scenes = sb_obj.get("scenes")
    if not isinstance(scenes, list) or not scenes:
        raise PipelineError(400, "INVALID_STORYBOARD", "storyboard.scenes must be a non-empty list", rpc_code=-32602)

    for idx, scene in enumerate(scenes):
        if not isinstance(scene, dict):
            raise PipelineError(400, "INVALID_STORYBOARD", f"storyboard.scenes[{idx}] must be an object", rpc_code=-32602)
        sid = scene.get("id")
        if not isinstance(sid, str) or not sid.strip():
            raise PipelineError(400, "INVALID_STORYBOARD", f"storyboard.scenes[{idx}].id must be a non-empty string", rpc_code=-32602)
        narration = scene.get("narration")
        if not isinstance(narration, str) or not narration.strip():
            raise PipelineError(400, "INVALID_STORYBOARD", f"storyboard.scenes[{idx}].narration must be a non-empty string", rpc_code=-32602)
        visual_prompt = scene.get("visual_prompt")
        if not isinstance(visual_prompt, str) or not visual_prompt.strip():
            raise PipelineError(400, "INVALID_STORYBOARD", f"storyboard.scenes[{idx}].visual_prompt must be a non-empty string", rpc_code=-32602)
        asset_src = scene.get("asset_source")
        if not isinstance(asset_src, str) or asset_src not in VALID_ASSET_SOURCES:
            raise PipelineError(
                400,
                "INVALID_STORYBOARD",
                f"storyboard.scenes[{idx}].asset_source must be one of {sorted(VALID_ASSET_SOURCES)}",
                rpc_code=-32602,
            )

    yt_meta = sb_obj.get("yt_metadata")
    if not isinstance(yt_meta, dict):
        raise PipelineError(400, "INVALID_STORYBOARD", "storyboard.yt_metadata must be an object", rpc_code=-32602)
    meta_title = yt_meta.get("title")
    if not isinstance(meta_title, str) or not meta_title.strip():
        raise PipelineError(400, "INVALID_STORYBOARD", "storyboard.yt_metadata.title must be a non-empty string", rpc_code=-32602)
    meta_desc = yt_meta.get("description")
    if not isinstance(meta_desc, str) or not meta_desc.strip():
        raise PipelineError(400, "INVALID_STORYBOARD", "storyboard.yt_metadata.description must be a non-empty string", rpc_code=-32602)
    meta_tags = yt_meta.get("tags")
    if not isinstance(meta_tags, list) or not all(isinstance(t, str) and t.strip() for t in meta_tags):
        raise PipelineError(400, "INVALID_STORYBOARD", "storyboard.yt_metadata.tags must be a list of non-empty strings", rpc_code=-32602)

    canonical_sb = json.dumps(sb_obj, ensure_ascii=False, indent=2) + "\n"
    try:
        sb_bytes = canonical_sb.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise PipelineError(400, "INVALID_STORYBOARD", "yt_storyboard_json contains invalid UTF-8 surrogates", rpc_code=-32602) from exc
    if len(sb_bytes) > MAX_TEXT_ARTIFACT_BYTES:
        raise PipelineError(
            413,
            "PAYLOAD_TOO_LARGE",
            f"canonical yt_storyboard_json exceeds {MAX_TEXT_ARTIFACT_BYTES} bytes",
            rpc_code=-32602,
        )

    return web_plan_md, sb_obj, canonical_sb


def _open_dir_nofollow(parent_fd: Optional[int], name: str, *, create: bool = False) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        if parent_fd is None:
            return os.open(name, flags)
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError as exc:
        if not create or parent_fd is None:
            raise PipelineError(404, "NOT_FOUND", "Target directory does not exist", rpc_code=-32004) from exc
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        try:
            return os.open(name, flags, dir_fd=parent_fd)
        except OSError as exc2:
            raise PipelineError(403, "SYMLINK_ESCAPE", "Unsafe or non-directory path component", rpc_code=-32003) from exc2
    except OSError as exc:
        raise PipelineError(403, "SYMLINK_ESCAPE", "Symlinks and unsafe directory components are forbidden", rpc_code=-32003) from exc


def _write_temp_file_in_dirfd(dir_fd: int, prefix: str, data: bytes) -> str:
    tmp_name = f".{prefix}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.close(fd)
    return tmp_name


def _atomic_write_json_in_dirfd(dir_fd: int, filename: str, payload: Any) -> None:
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    tmp_name = _write_temp_file_in_dirfd(dir_fd, filename, raw)
    try:
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _read_json_in_dirfd(dir_fd: int, filename: str) -> Dict[str, Any]:
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError as exc:
        raise PipelineError(404, "NOT_FOUND", f"Missing file: {filename}", rpc_code=-32004) from exc
    except OSError as exc:
        raise PipelineError(403, "SYMLINK_ESCAPE", f"Refused unsafe file open: {filename}", rpc_code=-32003) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PipelineError(403, "INVALID_FILE", f"Not a regular file: {filename}", rpc_code=-32003)
        if st.st_size > MAX_JSON_CONTROL_BYTES:
            raise PipelineError(500, "CORRUPT_STATE", f"Control file exceeds max size: {filename}")
        raw = os.read(fd, MAX_JSON_CONTROL_BYTES + 1)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise PipelineError(500, "CORRUPT_STATE", f"Control file is not a JSON object: {filename}")
        return parsed
    except PipelineError:
        raise
    except Exception as exc:
        raise PipelineError(500, "CORRUPT_STATE", f"Failed parsing {filename}: {exc}") from exc
    finally:
        os.close(fd)


class ContentPipeline:
    """Thread-safe & multi-process `flock`-serialized `content-pipeline` manager."""

    def __init__(
        self,
        root_dir: Optional[str] = None,
        *,
        max_topic_bytes: int = DEFAULT_MAX_TOPIC_BYTES,
        min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
        max_stream_asset_bytes: int = MAX_STREAM_ASSET_BYTES,
        stream_reservation_ttl_sec: int = DEFAULT_STREAM_RESERVATION_TTL_SEC,
        env: Optional[Mapping[str, str]] = None,
    ):
        e = os.environ if env is None else env
        raw_root = os.path.abspath(os.path.expanduser(root_dir)) if root_dir else default_pipeline_dir(e)
        self._configured_root = raw_root
        self.max_topic_bytes = max(1024, int(e.get("AGY_CONTENT_PIPELINE_MAX_TOPIC_BYTES") or max_topic_bytes))
        self.min_free_bytes = max(0, int(e.get("AGY_CONTENT_PIPELINE_MIN_FREE_BYTES") or min_free_bytes))
        self.max_stream_asset_bytes = max(1, int(max_stream_asset_bytes))
        self.stream_reservation_ttl_sec = max(1, int(stream_reservation_ttl_sec))

    @property
    def root_real(self) -> str:
        os.makedirs(self._configured_root, mode=0o700, exist_ok=True)
        resolved = os.path.realpath(self._configured_root)
        if not os.path.isdir(resolved):
            raise PipelineError(500, "STORAGE_ERROR", "Pipeline root is not a directory")
        return resolved

    def _ensure_root_fd(self) -> int:
        return _open_dir_nofollow(None, self.root_real, create=False)

    def _verify_realpath_containment(self, *parts: str) -> None:
        base = self.root_real
        cand = os.path.realpath(os.path.join(base, *parts))
        if cand != base and not cand.startswith(base + os.sep):
            raise PipelineError(403, "SYMLINK_ESCAPE", "Resolved path escapes pipeline sandbox", rpc_code=-32003)

    @contextlib.contextmanager
    def _topic_lock(self, topic_id: str):
        clean_tid = validate_topic_id(topic_id)
        root_fd = self._ensure_root_fd()
        locks_fd = -1
        lock_fd = -1
        try:
            locks_fd = _open_dir_nofollow(root_fd, ".locks", create=True)
            lock_name = f"{clean_tid}.lock"
            lock_fd = os.open(lock_name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=locks_fd)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield
        finally:
            if lock_fd >= 0:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(lock_fd)
                except OSError:
                    pass
            if locks_fd >= 0:
                try:
                    os.close(locks_fd)
                except OSError:
                    pass
            os.close(root_fd)

    def _open_topic_dirfd(self, topic_id: str, *, create: bool = False) -> Tuple[int, int]:
        clean_tid = validate_topic_id(topic_id)
        root_fd = self._ensure_root_fd()
        try:
            topic_fd = _open_dir_nofollow(root_fd, clean_tid, create=create)
        except BaseException:
            os.close(root_fd)
            raise
        self._verify_realpath_containment(clean_tid)
        return root_fd, topic_fd

    def _check_topic_visibility(self, topic_obj: Mapping[str, Any], auth: Optional[Mapping[str, Any]]) -> None:
        if auth is None:
            return
        ok, reason = check_pipeline_member_eligibility(auth)
        if not ok:
            raise PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)

        actor = str(auth.get("actor_id") or "").strip().lower()
        agent = auth.get("agent") if isinstance(auth.get("agent"), Mapping) else {}
        trust = str(agent.get("trust_level") or "").strip().lower()
        is_admin = trust == "local_admin" or bool(auth.get("is_coordinator_peer") or auth.get("is_legacy_coordinator"))

        allowed_agents = topic_obj.get("allowed_agents")
        if isinstance(allowed_agents, list) and allowed_agents:
            norm_allowed = {str(a).strip().lower() for a in allowed_agents if str(a).strip()}
            if not is_admin and actor not in norm_allowed:
                raise PipelineError(403, "TOPIC_FORBIDDEN", f"Topic {topic_obj.get('topic_id')!r} is restricted", rpc_code=-32003)

        topic_team = str(topic_obj.get("team_id") or "").strip()
        allowed_teams = set(auth.get("allowed_teams") or [])
        if topic_team and allowed_teams and not is_admin and topic_team not in allowed_teams:
            raise PipelineError(403, "TOPIC_FORBIDDEN", f"Topic {topic_obj.get('topic_id')!r} is outside allowed_teams", rpc_code=-32003)

    def _load_topic_unlocked(self, topic_id: str, auth: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        if auth is not None:
            ok, reason = check_pipeline_member_eligibility(auth)
            if not ok:
                raise PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)
        clean_tid = validate_topic_id(topic_id)
        root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
        try:
            topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
            self._check_topic_visibility(topic_obj, auth)
            if topic_obj.get("stage") == "planned":
                # Verify plan invariant: never expose `planned` with missing plan files.
                for rel in PLAN_LOCKED_PATHS:
                    sub, fname = rel.split("/", 1)
                    sub_fd = _open_dir_nofollow(topic_fd, sub, create=False)
                    try:
                        ffd = os.open(fname, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=sub_fd)
                        os.close(ffd)
                    except OSError as exc:
                        raise PipelineError(500, "CORRUPT_STATE", f"Planned topic missing required file: {rel}") from exc
                    finally:
                        os.close(sub_fd)
            return topic_obj
        finally:
            os.close(topic_fd)
            os.close(root_fd)

    def _compute_topic_usage_bytes_unlocked(self, topic_fd: int) -> int:
        total = 0
        for sub in ALLOWED_SUBDIRS:
            try:
                sub_fd = _open_dir_nofollow(topic_fd, sub, create=False)
            except PipelineError as exc:
                if exc.http_status == 404:
                    continue
                raise
            stack: List[int] = [sub_fd]
            while stack:
                cur_fd = stack.pop()
                try:
                    dup_fd = os.dup(cur_fd)
                    try:
                        names = os.listdir(dup_fd)
                    finally:
                        os.close(dup_fd)
                    for name in names:
                        if name in (".", "..") or name.startswith("."):
                            continue
                        try:
                            st = os.lstat(name, dir_fd=cur_fd)
                        except OSError:
                            continue
                        if stat.S_ISLNK(st.st_mode):
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            stack.append(_open_dir_nofollow(cur_fd, name, create=False))
                        elif stat.S_ISREG(st.st_mode):
                            total += int(st.st_size)
                finally:
                    os.close(cur_fd)
        return total

    def _rel_tmp_exists_nofollow_unlocked(self, topic_fd: int, parts: Sequence[str]) -> bool:
        if not parts:
            return False
        open_fds: List[int] = []
        try:
            cur_fd = topic_fd
            for seg in parts[:-1]:
                cur_fd = _open_dir_nofollow(cur_fd, seg, create=False)
                open_fds.append(cur_fd)
            lst = os.lstat(parts[-1], dir_fd=cur_fd)
            return stat.S_ISREG(lst.st_mode)
        except (OSError, PipelineError):
            return False
        finally:
            for fd_i in reversed(open_fds):
                try:
                    os.close(fd_i)
                except OSError:
                    pass

    def _load_reservations_unlocked(self, topic_fd: int, *, now: Optional[float] = None) -> Tuple[Dict[str, Dict[str, Any]], bool]:
        cur_now = time.time() if now is None else float(now)
        try:
            raw_obj = _read_json_in_dirfd(topic_fd, STREAM_RESERVATIONS_FILE)
        except PipelineError as exc:
            if exc.error_code in ("NOT_FOUND", "CORRUPT_STATE"):
                return {}, False
            raise
        raw_res = raw_obj.get("reservations")
        if not isinstance(raw_res, dict):
            return {}, bool(raw_obj)
        active: Dict[str, Dict[str, Any]] = {}
        dirty = False
        for tmp_key, entry in raw_res.items():
            if not isinstance(tmp_key, str) or not isinstance(entry, dict):
                dirty = True
                continue
            exp_at = entry.get("expires_at")
            tmp_parts = entry.get("tmp_parts")
            reserved_bytes = entry.get("bytes")
            if (
                not isinstance(exp_at, (int, float))
                or float(exp_at) <= cur_now
                or not isinstance(tmp_parts, list)
                or not all(isinstance(p, str) and p for p in tmp_parts)
                or isinstance(reserved_bytes, bool)
                or not isinstance(reserved_bytes, int)
                or reserved_bytes < 0
                or not self._rel_tmp_exists_nofollow_unlocked(topic_fd, tmp_parts)
            ):
                dirty = True
                continue
            active[tmp_key] = dict(entry)
        return active, dirty

    def _save_reservations_unlocked(self, topic_fd: int, reservations: Mapping[str, Mapping[str, Any]]) -> None:
        _atomic_write_json_in_dirfd(
            topic_fd,
            STREAM_RESERVATIONS_FILE,
            {"reservations": {k: dict(v) for k, v in reservations.items()}, "updated_at": time.time()},
        )

    def _reserved_stream_bytes_unlocked(self, topic_fd: int, *, exclude_tmp_name: str = "") -> int:
        active, dirty = self._load_reservations_unlocked(topic_fd)
        if dirty:
            self._save_reservations_unlocked(topic_fd, active)
        total = 0
        for tmp_key, entry in active.items():
            if exclude_tmp_name and tmp_key == exclude_tmp_name:
                continue
            total += int(entry.get("bytes") or 0)
        return total

    def _check_storage_budget_unlocked(
        self,
        topic_fd: int,
        incoming_bytes: int,
        existing_bytes: int = 0,
        *,
        include_reservations: bool = True,
        exclude_tmp_name: str = "",
    ) -> None:
        delta = max(0, int(incoming_bytes) - max(0, int(existing_bytes)))
        used = self._compute_topic_usage_bytes_unlocked(topic_fd)
        reserved = (
            self._reserved_stream_bytes_unlocked(topic_fd, exclude_tmp_name=exclude_tmp_name)
            if include_reservations
            else 0
        )
        if used + reserved + delta > self.max_topic_bytes:
            raise PipelineError(
                413,
                "TOPIC_QUOTA_EXCEEDED",
                f"Topic storage quota ({self.max_topic_bytes} bytes) exceeded",
                rpc_code=-32000,
            )
        if self.min_free_bytes > 0:
            stv = os.fstatvfs(topic_fd)
            avail = int(stv.f_bavail) * int(stv.f_frsize)
            if avail - reserved - delta < self.min_free_bytes:
                raise PipelineError(
                    507,
                    "INSUFFICIENT_STORAGE",
                    "Insufficient disk space in content-pipeline storage",
                    rpc_code=-32000,
                )

    def create_topic(
        self,
        topic_id: str,
        *,
        title: str = "",
        team_id: str = "",
        stage: str = "candidate",
        allowed_agents: Optional[Sequence[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        created_by: str = "local_operator",
    ) -> Dict[str, Any]:
        clean_tid = validate_topic_id(topic_id)
        if stage not in STAGES_SET:
            raise PipelineError(400, "INVALID_STAGE", f"Invalid stage: {stage!r}")
        if metadata is not None and not isinstance(metadata, dict):
            raise PipelineError(400, "INVALID_METADATA", "metadata must be an object")
        clean_meta = copy.deepcopy(metadata or {})
        federation_registry.reject_plaintext_secrets(clean_meta, path="topic.metadata")
        clean_allowed: List[str] = []
        if allowed_agents:
            for aid in allowed_agents:
                clean_allowed.append(federation_registry.validate_agent_id(aid))
        clean_team = federation_registry.validate_team_id(team_id, allow_empty=True) if team_id else ""

        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=True)
            try:
                try:
                    _read_json_in_dirfd(topic_fd, "topic.json")
                    raise PipelineError(409, "TOPIC_EXISTS", f"Topic already exists: {clean_tid}")
                except PipelineError as exc:
                    if exc.error_code != "NOT_FOUND":
                        raise
                for sub in ALLOWED_SUBDIRS:
                    sfd = _open_dir_nofollow(topic_fd, sub, create=True)
                    os.close(sfd)
                now = time.time()
                topic_obj = {
                    "topic_id": clean_tid,
                    "title": str(title or clean_tid).strip()[:200],
                    "team_id": clean_team,
                    "allowed_agents": clean_allowed,
                    "stage": stage,
                    "lease_id": None,
                    "lease_gen": 0,
                    "claimed_by": None,
                    "lease_expires_at": None,
                    "created_by": str(created_by or "local_operator"),
                    "created_at": now,
                    "updated_at": now,
                    "plan_files": {},
                    "side_effects": {},
                    "metadata": clean_meta,
                }
                _atomic_write_json_in_dirfd(topic_fd, "topic.json", topic_obj)
                return copy.deepcopy(topic_obj)
            finally:
                os.close(topic_fd)
                os.close(root_fd)

    def set_stage(self, topic_id: str, stage: str, *, actor_id: str = "local_operator") -> Dict[str, Any]:
        """Local operator stage transition (never exposed to untrusted/remote MCP)."""
        clean_tid = validate_topic_id(topic_id)
        if stage not in STAGES_SET:
            raise PipelineError(400, "INVALID_STAGE", f"Invalid stage: {stage!r}")
        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            try:
                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                topic_obj["stage"] = stage
                topic_obj["lease_id"] = None
                topic_obj["claimed_by"] = None
                topic_obj["lease_expires_at"] = None
                topic_obj["updated_at"] = time.time()
                topic_obj["stage_updated_by"] = str(actor_id)
                _atomic_write_json_in_dirfd(topic_fd, "topic.json", topic_obj)
                return copy.deepcopy(topic_obj)
            finally:
                os.close(topic_fd)
                os.close(root_fd)

    def list_topics(
        self,
        *,
        auth: Optional[Mapping[str, Any]] = None,
        stage: Optional[str] = None,
        limit: int = DEFAULT_LIST_LIMIT,
    ) -> Dict[str, Any]:
        if auth is not None:
            ok, reason = check_pipeline_member_eligibility(auth)
            if not ok:
                raise PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise PipelineError(400, "INVALID_LIMIT", "limit must be a positive integer", rpc_code=-32602)
        eff_limit = min(limit, MAX_LIST_LIMIT)
        if stage is not None and stage != "":
            if not isinstance(stage, str) or stage not in STAGES_SET:
                raise PipelineError(400, "INVALID_STAGE", f"Invalid stage filter: {stage!r}", rpc_code=-32602)

        root_fd = self._ensure_root_fd()
        try:
            dup_fd = os.dup(root_fd)
            try:
                names = sorted(os.listdir(dup_fd))
            finally:
                os.close(dup_fd)

            topics: List[Dict[str, Any]] = []
            truncated = False
            for name in names:
                if name.startswith(".") or not TOPIC_ID_RE.fullmatch(name):
                    continue
                try:
                    st = os.lstat(name, dir_fd=root_fd)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    continue
                try:
                    topic_obj = self._load_topic_unlocked(name, auth=auth)
                except PipelineError as exc:
                    if exc.http_status in (403, 404):
                        continue
                    continue
                if stage and topic_obj.get("stage") != stage:
                    continue
                if len(topics) >= eff_limit:
                    truncated = True
                    break
                topics.append(topic_obj)
            return {
                "ok": True,
                "visibility_policy": TOPIC_VISIBILITY_POLICY,
                "topics": topics,
                "truncated": truncated,
                "limit": eff_limit,
            }
        finally:
            os.close(root_fd)

    def get_topic(self, topic_id: str, *, auth: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        topic_obj = self._load_topic_unlocked(topic_id, auth=auth)
        return {
            "ok": True,
            "visibility_policy": TOPIC_VISIBILITY_POLICY,
            "topic": topic_obj,
        }

    def claim_topic(
        self,
        topic_id: str,
        *,
        actor_id: str,
        expected_stage: str = "approved_for_hark",
        target_stage: str = "planning_in_progress",
        lease_sec: int = DEFAULT_LEASE_SEC,
        auth: Optional[Mapping[str, Any]] = None,
        is_remote: bool = True,
    ) -> Dict[str, Any]:
        if auth is not None:
            ok, reason = check_pipeline_member_eligibility(auth)
            if not ok:
                raise PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)
        clean_tid = validate_topic_id(topic_id)
        if isinstance(lease_sec, bool) or not isinstance(lease_sec, int) or lease_sec < MIN_LEASE_SEC or lease_sec > MAX_LEASE_SEC:
            raise PipelineError(
                400,
                "INVALID_LEASE_SEC",
                f"lease_sec must be an integer between {MIN_LEASE_SEC} and {MAX_LEASE_SEC}",
                rpc_code=-32602,
            )
        if not isinstance(expected_stage, str) or expected_stage not in STAGES_SET:
            raise PipelineError(400, "INVALID_STAGE", f"Invalid expected_stage: {expected_stage!r}", rpc_code=-32602)
        if not isinstance(target_stage, str) or target_stage not in STAGES_SET:
            raise PipelineError(400, "INVALID_STAGE", f"Invalid target_stage: {target_stage!r}", rpc_code=-32602)
        if (is_remote and target_stage in REMOTE_FORBIDDEN_TARGET_STAGES) or target_stage not in CLAIM_ALLOWED_TRANSITIONS:
            raise PipelineError(
                403,
                "STAGE_FORBIDDEN",
                f"Stage {target_stage!r} cannot be granted via claim_topic",
                rpc_code=-32003,
            )
        allowed_from = CLAIM_ALLOWED_TRANSITIONS[target_stage]

        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            try:
                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                self._check_topic_visibility(topic_obj, auth)
                now = time.time()
                cur_stage = str(topic_obj.get("stage") or "")
                cur_exp = topic_obj.get("lease_expires_at")
                has_active_lease = (
                    topic_obj.get("lease_id") is not None
                    and isinstance(cur_exp, (int, float))
                    and now < float(cur_exp)
                )

                # Allow either exact expected_stage in the explicit transition allowlist
                # (with no active unexpired lease) or expired lease reclaim on target_stage.
                can_reclaim_expired = (
                    cur_stage == target_stage
                    and not has_active_lease
                    and expected_stage in allowed_from
                )
                if cur_stage == expected_stage:
                    if cur_stage not in allowed_from:
                        raise PipelineError(
                            403,
                            "STAGE_TRANSITION_FORBIDDEN",
                            f"Cannot transition topic {clean_tid!r} from {cur_stage!r} to {target_stage!r} via claim",
                            rpc_code=-32003,
                        )
                    if has_active_lease:
                        raise PipelineError(
                            409,
                            "LEASE_CONFLICT",
                            f"Topic {clean_tid!r} already has an active lease held by {topic_obj.get('claimed_by')!r}",
                        )
                elif not can_reclaim_expired:
                    if cur_stage == target_stage and has_active_lease and expected_stage in allowed_from:
                        raise PipelineError(
                            409,
                            "LEASE_CONFLICT",
                            f"Topic {clean_tid!r} already has an active lease held by {topic_obj.get('claimed_by')!r}",
                        )
                    raise PipelineError(
                        409,
                        "STAGE_CONFLICT",
                        f"Topic {clean_tid!r} is in stage {cur_stage!r}, expected {expected_stage!r}",
                    )

                new_gen = int(topic_obj.get("lease_gen") or 0) + 1
                new_lease_id = secrets.token_hex(16)
                expires_at = now + float(lease_sec)
                topic_obj["stage"] = target_stage
                topic_obj["lease_id"] = new_lease_id
                topic_obj["lease_gen"] = new_gen
                topic_obj["claimed_by"] = str(actor_id)
                topic_obj["claimed_at"] = now
                topic_obj["lease_expires_at"] = expires_at
                topic_obj["updated_at"] = now
                _atomic_write_json_in_dirfd(topic_fd, "topic.json", topic_obj)
                return {
                    "ok": True,
                    "topic_id": clean_tid,
                    "stage": target_stage,
                    "lease_id": new_lease_id,
                    "lease_gen": new_gen,
                    "claimed_by": str(actor_id),
                    "lease_expires_at": expires_at,
                }
            finally:
                os.close(topic_fd)
                os.close(root_fd)

    def submit_plan(
        self,
        topic_id: str,
        *,
        actor_id: str,
        lease_id: Any,
        web_plan_md: Any,
        yt_storyboard_json: Any,
        auth: Optional[Mapping[str, Any]] = None,
        before_second_write_hook: Optional[Callable[[], None]] = None,
        before_topic_commit_hook: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        if auth is not None:
            ok, reason = check_pipeline_member_eligibility(auth)
            if not ok:
                raise PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)
        clean_tid = validate_topic_id(topic_id)
        if not isinstance(lease_id, str) or not lease_id.strip():
            raise PipelineError(400, "INVALID_LEASE_ID", "lease_id must be a non-empty string", rpc_code=-32602)
        clean_lease_id = lease_id.strip()

        clean_web_md, _sb_obj, canonical_sb = validate_plan_payload(web_plan_md, yt_storyboard_json)
        web_bytes = clean_web_md.encode("utf-8")
        sb_bytes = canonical_sb.encode("utf-8")
        web_sha = hashlib.sha256(web_bytes).hexdigest()
        sb_sha = hashlib.sha256(sb_bytes).hexdigest()

        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            plan_fd = -1
            tmp_web: Optional[str] = None
            tmp_sb: Optional[str] = None
            try:
                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                self._check_topic_visibility(topic_obj, auth)
                now = time.time()
                cur_stage = str(topic_obj.get("stage") or "")
                cur_lease = topic_obj.get("lease_id")
                cur_holder = str(topic_obj.get("claimed_by") or "")
                cur_exp = topic_obj.get("lease_expires_at")

                if cur_stage != "planning_in_progress":
                    raise PipelineError(
                        409,
                        "STAGE_CONFLICT",
                        f"Topic {clean_tid!r} is in stage {cur_stage!r}, expected 'planning_in_progress'",
                    )
                if not isinstance(cur_lease, str) or not hmac.compare_digest(cur_lease, clean_lease_id):
                    raise PipelineError(409, "LEASE_CONFLICT", "Invalid or stale lease_id")
                if cur_holder != str(actor_id):
                    raise PipelineError(409, "LEASE_CONFLICT", "Lease is held by another actor")
                if not isinstance(cur_exp, (int, float)) or now >= float(cur_exp):
                    raise PipelineError(409, "LEASE_EXPIRED", "Lease has expired")

                self._check_storage_budget_unlocked(topic_fd, len(web_bytes) + len(sb_bytes))

                plan_fd = _open_dir_nofollow(topic_fd, "02-plan", create=True)
                self._verify_realpath_containment(clean_tid, "02-plan")

                # Crash-safe two-phase write: stage and fsync both temp files BEFORE replacing either.
                tmp_web = _write_temp_file_in_dirfd(plan_fd, "web-plan.md", web_bytes)
                if before_second_write_hook is not None:
                    before_second_write_hook()
                tmp_sb = _write_temp_file_in_dirfd(plan_fd, "yt-storyboard.json", sb_bytes)

                os.replace(tmp_web, "web-plan.md", src_dir_fd=plan_fd, dst_dir_fd=plan_fd)
                tmp_web = None
                os.replace(tmp_sb, "yt-storyboard.json", src_dir_fd=plan_fd, dst_dir_fd=plan_fd)
                tmp_sb = None
                try:
                    os.fsync(plan_fd)
                except OSError:
                    pass

                if before_topic_commit_hook is not None:
                    before_topic_commit_hook()

                plan_files = {
                    "02-plan/web-plan.md": {"size": len(web_bytes), "sha256": web_sha},
                    "02-plan/yt-storyboard.json": {"size": len(sb_bytes), "sha256": sb_sha},
                }
                topic_obj["stage"] = "planned"
                topic_obj["lease_id"] = None
                topic_obj["claimed_by"] = None
                topic_obj["lease_expires_at"] = None
                topic_obj["planned_by"] = str(actor_id)
                topic_obj["planned_at"] = now
                topic_obj["updated_at"] = now
                topic_obj["plan_files"] = plan_files
                _atomic_write_json_in_dirfd(topic_fd, "topic.json", topic_obj)

                return {
                    "ok": True,
                    "plan_committed": True,
                    "topic_id": clean_tid,
                    "stage": "planned",
                    "lease_gen": topic_obj.get("lease_gen"),
                    "plan_files": plan_files,
                }
            finally:
                for tmp_name in (tmp_web, tmp_sb):
                    if tmp_name and plan_fd >= 0:
                        try:
                            os.unlink(tmp_name, dir_fd=plan_fd)
                        except OSError:
                            pass
                if plan_fd >= 0:
                    os.close(plan_fd)
                os.close(topic_fd)
                os.close(root_fd)

    def update_side_effects(
        self,
        topic_id: str,
        *,
        sync_status: Optional[Dict[str, Any]] = None,
        notify_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        clean_tid = validate_topic_id(topic_id)
        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            try:
                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                se = dict(topic_obj.get("side_effects") or {})
                if sync_status is not None:
                    se["sync"] = copy.deepcopy(sync_status)
                if notify_status is not None:
                    se["notify"] = copy.deepcopy(notify_status)
                topic_obj["side_effects"] = se
                topic_obj["updated_at"] = time.time()
                _atomic_write_json_in_dirfd(topic_fd, "topic.json", topic_obj)
                return copy.deepcopy(se)
            finally:
                os.close(topic_fd)
                os.close(root_fd)

    def artifact(
        self,
        *,
        action: str,
        topic_id: str,
        rel_path: str = "",
        content: Optional[str] = None,
        limit: int = DEFAULT_LIST_LIMIT,
        actor_id: str = "",
        auth: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if auth is not None:
            ok, reason = check_pipeline_member_eligibility(auth)
            if not ok:
                raise PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)

        act = str(action or "").strip().lower()
        if act not in ("list", "read", "write"):
            raise PipelineError(400, "INVALID_ACTION", f"Unsupported artifact action: {action!r}", rpc_code=-32602)

        clean_tid = validate_topic_id(topic_id)

        if act == "list":
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise PipelineError(400, "INVALID_LIMIT", "limit must be a positive integer", rpc_code=-32602)
            eff_limit = min(limit, MAX_LIST_LIMIT)
            norm_rel, parts = validate_rel_path(rel_path or "", allow_empty=True, require_file=False)
            self._load_topic_unlocked(clean_tid, auth=auth)
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            try:
                entries: List[Dict[str, Any]] = []
                truncated = False
                scan_roots: List[Tuple[str, List[str]]] = (
                    [(sub, []) for sub in ALLOWED_SUBDIRS] if not parts else [(parts[0], parts[1:])]
                )
                for sub, sub_parts in scan_roots:
                    if truncated:
                        break
                    try:
                        cur_fd = _open_dir_nofollow(topic_fd, sub, create=False)
                    except PipelineError as exc:
                        if exc.http_status == 404:
                            continue
                        raise
                    prefix_parts = [sub]
                    open_chain = [cur_fd]
                    try:
                        for seg in sub_parts:
                            nxt_fd = _open_dir_nofollow(cur_fd, seg, create=False)
                            open_chain.append(nxt_fd)
                            cur_fd = nxt_fd
                            prefix_parts.append(seg)
                    except PipelineError as exc:
                        for fd_i in reversed(open_chain):
                            os.close(fd_i)
                        if exc.http_status == 404:
                            continue
                        raise

                    stack: List[Tuple[int, str]] = [(cur_fd, "/".join(prefix_parts))]
                    # Close intermediate ancestor fds (cur_fd is managed by stack)
                    for fd_i in open_chain[:-1]:
                        os.close(fd_i)
                    while stack:
                        dir_fd, cur_rel = stack.pop()
                        try:
                            dup_fd = os.dup(dir_fd)
                            try:
                                names = sorted(os.listdir(dup_fd))
                            finally:
                                os.close(dup_fd)
                            for name in names:
                                if (
                                    not name
                                    or name in (".", "..")
                                    or name.startswith(".")
                                    or name.endswith((".tmp", ".lock"))
                                    or name in RESERVED_CONTROL_NAMES
                                ):
                                    continue
                                try:
                                    st = os.lstat(name, dir_fd=dir_fd)
                                except OSError:
                                    continue
                                if stat.S_ISLNK(st.st_mode):
                                    continue
                                child_rel = f"{cur_rel}/{name}"
                                if stat.S_ISDIR(st.st_mode):
                                    if not truncated:
                                        stack.append((_open_dir_nofollow(dir_fd, name, create=False), child_rel))
                                elif stat.S_ISREG(st.st_mode):
                                    if len(entries) >= eff_limit:
                                        truncated = True
                                        break
                                    entries.append({"rel_path": child_rel, "size": int(st.st_size)})
                        finally:
                            os.close(dir_fd)
                return {
                    "ok": True,
                    "action": "list",
                    "topic_id": clean_tid,
                    "rel_path": norm_rel,
                    "entries": entries,
                    "truncated": truncated,
                    "limit": eff_limit,
                }
            finally:
                os.close(topic_fd)
                os.close(root_fd)

        norm_rel, parts = validate_rel_path(rel_path, allow_empty=False, require_file=True)

        if act == "read":
            self._load_topic_unlocked(clean_tid, auth=auth)
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            open_fds: List[int] = [root_fd, topic_fd]
            try:
                cur_fd = topic_fd
                for seg in parts[:-1]:
                    cur_fd = _open_dir_nofollow(cur_fd, seg, create=False)
                    open_fds.append(cur_fd)
                self._verify_realpath_containment(clean_tid, *parts)
                leaf = parts[-1]
                try:
                    ffd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                except FileNotFoundError as exc:
                    raise PipelineError(404, "NOT_FOUND", f"Artifact not found: {norm_rel}", rpc_code=-32004) from exc
                except OSError as exc:
                    raise PipelineError(403, "SYMLINK_ESCAPE", "Symlinks are forbidden inside content-pipeline", rpc_code=-32003) from exc
                open_fds.append(ffd)
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode):
                    raise PipelineError(403, "INVALID_FILE", "Target is not a regular file", rpc_code=-32003)
                if fst.st_size > MAX_TEXT_ARTIFACT_BYTES:
                    raise PipelineError(
                        413,
                        "PAYLOAD_TOO_LARGE",
                        f"Artifact exceeds text read ceiling ({MAX_TEXT_ARTIFACT_BYTES} bytes)",
                        rpc_code=-32000,
                    )
                raw = os.read(ffd, MAX_TEXT_ARTIFACT_BYTES + 1)
                if len(raw) > MAX_TEXT_ARTIFACT_BYTES:
                    raise PipelineError(
                        413,
                        "PAYLOAD_TOO_LARGE",
                        f"Artifact exceeds text read ceiling ({MAX_TEXT_ARTIFACT_BYTES} bytes)",
                        rpc_code=-32000,
                    )
                if b"\x00" in raw:
                    raise PipelineError(400, "INVALID_TEXT_ENCODING", "Binary NUL bytes are not valid in text artifacts", rpc_code=-32602)
                try:
                    text = raw.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    raise PipelineError(400, "INVALID_TEXT_ENCODING", "Artifact is not valid UTF-8 text", rpc_code=-32602) from exc
                return {
                    "ok": True,
                    "action": "read",
                    "topic_id": clean_tid,
                    "rel_path": norm_rel,
                    "size": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "content": text,
                }
            finally:
                for fd_i in reversed(open_fds):
                    try:
                        os.close(fd_i)
                    except OSError:
                        pass

        # act == "write"
        if norm_rel in PLAN_LOCKED_PATHS:
            raise PipelineError(
                403,
                "PLAN_FILE_LOCKED",
                "Canonical plan files must be submitted via pipeline_submit_plan with an active lease",
                rpc_code=-32003,
            )
        if not isinstance(content, str):
            raise PipelineError(400, "INVALID_CONTENT", "content must be a UTF-8 string", rpc_code=-32602)
        if "\x00" in content:
            raise PipelineError(400, "INVALID_TEXT_ENCODING", "content must not contain NUL bytes", rpc_code=-32602)
        try:
            raw_bytes = content.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise PipelineError(400, "INVALID_TEXT_ENCODING", "content contains invalid UTF-8 surrogates", rpc_code=-32602) from exc
        if len(raw_bytes) > MAX_TEXT_ARTIFACT_BYTES:
            raise PipelineError(
                413,
                "PAYLOAD_TOO_LARGE",
                f"content exceeds text write ceiling ({MAX_TEXT_ARTIFACT_BYTES} bytes)",
                rpc_code=-32602,
            )

        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            open_fds = [root_fd, topic_fd]
            tmp_name: Optional[str] = None
            parent_fd = -1
            try:
                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                self._check_topic_visibility(topic_obj, auth)
                cur_fd = topic_fd
                for seg in parts[:-1]:
                    cur_fd = _open_dir_nofollow(cur_fd, seg, create=True)
                    open_fds.append(cur_fd)
                parent_fd = cur_fd
                self._verify_realpath_containment(clean_tid, *parts[:-1])
                leaf = parts[-1]
                existing_size = 0
                try:
                    lst = os.lstat(leaf, dir_fd=parent_fd)
                    if stat.S_ISLNK(lst.st_mode):
                        raise PipelineError(403, "SYMLINK_ESCAPE", "Cannot overwrite symlink", rpc_code=-32003)
                    if stat.S_ISDIR(lst.st_mode):
                        raise PipelineError(400, "INVALID_PATH", "Target path is a directory", rpc_code=-32602)
                    existing_size = int(lst.st_size)
                except FileNotFoundError:
                    existing_size = 0

                self._check_storage_budget_unlocked(topic_fd, len(raw_bytes), existing_bytes=existing_size)
                tmp_name = _write_temp_file_in_dirfd(parent_fd, leaf, raw_bytes)
                os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                tmp_name = None
                try:
                    os.fsync(parent_fd)
                except OSError:
                    pass

                sha_hex = hashlib.sha256(raw_bytes).hexdigest()
                return {
                    "ok": True,
                    "action": "write",
                    "topic_id": clean_tid,
                    "rel_path": norm_rel,
                    "bytes_written": len(raw_bytes),
                    "sha256": sha_hex,
                    "written_by": str(actor_id),
                }
            finally:
                if tmp_name and parent_fd >= 0:
                    try:
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    except OSError:
                        pass
                for fd_i in reversed(open_fds):
                    try:
                        os.close(fd_i)
                    except OSError:
                        pass

    def prepare_stream_upload(
        self,
        topic_id: str,
        rel_path: str,
        *,
        auth: Mapping[str, Any],
        content_length: int,
    ) -> Dict[str, Any]:
        """Validate permissions, framing bounds, path, and disk budget; open verified temp fd."""
        clean_tid = validate_topic_id(topic_id)
        norm_rel, parts = validate_rel_path(
            rel_path,
            allow_empty=False,
            require_file=True,
            allowed_subdirs=STREAM_UPLOAD_SUBDIRS,
        )
        leaf = parts[-1]
        _, ext = os.path.splitext(leaf)
        if not ext or ext.lower() not in STREAM_ALLOWED_EXTENSIONS:
            raise PipelineError(
                415,
                "UNSUPPORTED_MEDIA_TYPE",
                f"File extension {ext or '(none)'!r} is not allowed for binary asset upload",
            )
        if content_length > self.max_stream_asset_bytes:
            raise PipelineError(
                413,
                "PAYLOAD_TOO_LARGE",
                f"Asset size exceeds maximum ({self.max_stream_asset_bytes} bytes)",
            )

        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            open_fds: List[int] = [root_fd, topic_fd]
            try:
                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                self._check_topic_visibility(topic_obj, auth)
                cur_fd = topic_fd
                for seg in parts[:-1]:
                    cur_fd = _open_dir_nofollow(cur_fd, seg, create=True)
                    open_fds.append(cur_fd)
                self._verify_realpath_containment(clean_tid, *parts[:-1])

                existing_size = 0
                try:
                    lst = os.lstat(leaf, dir_fd=cur_fd)
                    if stat.S_ISLNK(lst.st_mode):
                        raise PipelineError(403, "SYMLINK_ESCAPE", "Cannot overwrite symlink")
                    if stat.S_ISDIR(lst.st_mode):
                        raise PipelineError(400, "INVALID_PATH", "Target path is a directory")
                    existing_size = int(lst.st_size)
                except FileNotFoundError:
                    existing_size = 0

                self._check_storage_budget_unlocked(topic_fd, content_length, existing_bytes=existing_size)
                tmp_name = f".{leaf}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
                tmp_fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=cur_fd,
                )
                try:
                    reservations, _ = self._load_reservations_unlocked(topic_fd)
                    now = time.time()
                    reservations[tmp_name] = {
                        "rel_path": norm_rel,
                        "tmp_parts": list(parts[:-1]) + [tmp_name],
                        "bytes": max(0, int(content_length) - existing_size),
                        "pid": os.getpid(),
                        "created_at": now,
                        "expires_at": now + float(self.stream_reservation_ttl_sec),
                    }
                    self._save_reservations_unlocked(topic_fd, reservations)
                except BaseException:
                    try:
                        os.close(tmp_fd)
                    except OSError:
                        pass
                    try:
                        os.unlink(tmp_name, dir_fd=cur_fd)
                    except OSError:
                        pass
                    raise
                # Transfer ownership of cur_fd to caller; close other fds.
                open_fds.pop()
                for fd_i in reversed(open_fds):
                    os.close(fd_i)
                return {
                    "topic_id": clean_tid,
                    "rel_path": norm_rel,
                    "parts": parts,
                    "leaf": leaf,
                    "parent_fd": cur_fd,
                    "tmp_name": tmp_name,
                    "tmp_fd": tmp_fd,
                }
            except BaseException:
                for fd_i in reversed(open_fds):
                    try:
                        os.close(fd_i)
                    except OSError:
                        pass
                raise

    def commit_stream_upload(
        self,
        *,
        topic_id: str,
        rel_path: str,
        parts: Sequence[str],
        leaf: str,
        parent_fd: int,
        tmp_name: str,
        size: int,
        sha256_hex: str,
        actor_id: str,
        auth: Optional[Mapping[str, Any]] = None,
        auth_revalidator: Optional[Callable[[], Mapping[str, Any]]] = None,
        commit_guard: Optional[Callable[[], Any]] = None,
    ) -> Dict[str, Any]:
        """Atomically promote streamed temp file and update `assets_manifest.json` under `flock`."""
        clean_tid = validate_topic_id(topic_id)
        with self._topic_lock(clean_tid):
            root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
            try:
                reservations, dirty_res = self._load_reservations_unlocked(topic_fd)
                if tmp_name in reservations:
                    reservations.pop(tmp_name, None)
                    dirty_res = True
                if dirty_res:
                    self._save_reservations_unlocked(topic_fd, reservations)

                topic_obj = _read_json_in_dirfd(topic_fd, "topic.json")
                pre_auth = auth_revalidator() if auth_revalidator is not None else auth
                if pre_auth is not None:
                    self._check_topic_visibility(topic_obj, pre_auth)

                self._verify_realpath_containment(clean_tid, *parts[:-1])

                try:
                    tmp_st = os.lstat(tmp_name, dir_fd=parent_fd)
                    if stat.S_ISLNK(tmp_st.st_mode) or not stat.S_ISREG(tmp_st.st_mode):
                        raise PipelineError(403, "SYMLINK_ESCAPE", "Upload temp file is not a regular file")
                except FileNotFoundError as exc:
                    raise PipelineError(500, "UPLOAD_FAILED", "Upload temp file missing before commit") from exc

                existing_size = 0
                try:
                    lst = os.lstat(leaf, dir_fd=parent_fd)
                    if stat.S_ISLNK(lst.st_mode):
                        raise PipelineError(403, "SYMLINK_ESCAPE", "Cannot overwrite symlink")
                    if stat.S_ISDIR(lst.st_mode):
                        raise PipelineError(400, "INVALID_PATH", "Target path is a directory")
                    existing_size = int(lst.st_size)
                except FileNotFoundError:
                    existing_size = 0

                actual_bytes = max(int(size), int(tmp_st.st_size))
                self._check_storage_budget_unlocked(
                    topic_fd,
                    actual_bytes,
                    existing_bytes=existing_size,
                    include_reservations=False,
                )

                # Short critical section mutually exclusive with federation_registry mutations:
                # revalidate real-time token/visibility right before atomic replace & manifest write.
                guard_cm = commit_guard() if commit_guard is not None else contextlib.nullcontext()
                with guard_cm:
                    if auth_revalidator is not None:
                        active_auth = auth_revalidator()
                        if active_auth is not None:
                            self._check_topic_visibility(topic_obj, active_auth)
                    elif auth is not None:
                        self._check_topic_visibility(topic_obj, auth)

                    os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    try:
                        os.fsync(parent_fd)
                    except OSError:
                        pass

                    try:
                        manifest = _read_json_in_dirfd(topic_fd, "assets_manifest.json")
                    except PipelineError as exc:
                        if exc.error_code == "NOT_FOUND":
                            manifest = {"topic_id": clean_tid, "assets": {}}
                        else:
                            raise
                    assets = dict(manifest.get("assets") or {})
                    entry = {
                        "rel_path": rel_path,
                        "size": int(size),
                        "sha256": str(sha256_hex),
                        "uploaded_by": str(actor_id),
                        "updated_at": time.time(),
                    }
                    assets[rel_path] = entry
                    manifest["topic_id"] = clean_tid
                    manifest["assets"] = assets
                    manifest["updated_at"] = entry["updated_at"]
                    _atomic_write_json_in_dirfd(topic_fd, "assets_manifest.json", manifest)
                return {
                    "ok": True,
                    "topic_id": clean_tid,
                    "rel_path": rel_path,
                    "size": int(size),
                    "sha256": str(sha256_hex),
                }
            except BaseException:
                if parent_fd >= 0 and tmp_name:
                    try:
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    except OSError:
                        pass
                raise
            finally:
                os.close(topic_fd)
                os.close(root_fd)

    @staticmethod
    def abort_stream_upload(parent_fd: int, tmp_name: str, tmp_fd: int = -1) -> None:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if parent_fd >= 0:
            if tmp_name:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
            try:
                os.close(parent_fd)
            except OSError:
                pass

    def open_stream_download(
        self,
        topic_id: str,
        rel_path: str,
        *,
        auth: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Validate visibility & path, open committed asset via `O_NOFOLLOW`, return `(fd, size, filename)`."""
        clean_tid = validate_topic_id(topic_id)
        norm_rel, parts = validate_rel_path(
            rel_path,
            allow_empty=False,
            require_file=True,
            allowed_subdirs=ALLOWED_SUBDIRS,
        )
        self._load_topic_unlocked(clean_tid, auth=auth)
        root_fd, topic_fd = self._open_topic_dirfd(clean_tid, create=False)
        open_fds: List[int] = [root_fd, topic_fd]
        try:
            cur_fd = topic_fd
            for seg in parts[:-1]:
                cur_fd = _open_dir_nofollow(cur_fd, seg, create=False)
                open_fds.append(cur_fd)
            self._verify_realpath_containment(clean_tid, *parts)
            leaf = parts[-1]
            try:
                ffd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                raise PipelineError(404, "NOT_FOUND", f"Asset not found: {norm_rel}") from exc
            except OSError as exc:
                raise PipelineError(403, "SYMLINK_ESCAPE", "Symlinks are forbidden inside content-pipeline") from exc
            try:
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode):
                    raise PipelineError(403, "INVALID_FILE", "Target is not a regular file")
            except BaseException:
                os.close(ffd)
                raise
            safe_filename = re.sub(r'[^A-Za-z0-9._-]', "_", leaf) or "asset.bin"
            return {
                "fd": ffd,
                "size": int(fst.st_size),
                "filename": safe_filename,
                "rel_path": norm_rel,
            }
        finally:
            for fd_i in reversed(open_fds):
                try:
                    os.close(fd_i)
                except OSError:
                    pass


def _cli_sync_drive(topic_id: str, root_dir: Optional[str]) -> Dict[str, Any]:
    scripts_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
    for cand_dir in (os.path.dirname(os.path.abspath(__file__)), scripts_dir):
        if cand_dir not in sys.path and os.path.isfile(os.path.join(cand_dir, "gdrive_sync.py")):
            sys.path.insert(0, cand_dir)
            break
    import gdrive_sync  # type: ignore

    return gdrive_sync.sync_topic(topic_id, root_dir=root_dir)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Content Pipeline state machine & operator CLI")
    parser.add_argument("--root-dir", default=None, help="Override AGY_CONTENT_PIPELINE_DIR")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create-topic", help="Create a new pipeline topic")
    p_create.add_argument("topic_id")
    p_create.add_argument("--title", default="")
    p_create.add_argument("--team-id", default="")
    p_create.add_argument("--stage", default="candidate")

    p_app = sub.add_parser("approve-for-hark", help="Approve topic for Hark planning")
    p_app.add_argument("topic_id")

    p_list = sub.add_parser("list", help="List pipeline topics")
    p_list.add_argument("--stage", default=None)
    p_list.add_argument("--limit", type=int, default=DEFAULT_LIST_LIMIT)

    p_get = sub.add_parser("get", help="Get topic details")
    p_get.add_argument("topic_id")

    p_stage = sub.add_parser("set-stage", help="Set topic stage (local operator only)")
    p_stage.add_argument("topic_id")
    p_stage.add_argument("stage")

    p_sync = sub.add_parser("sync-drive", help="Run incremental Google Drive sync for topic")
    p_sync.add_argument("topic_id")

    args = parser.parse_args(argv)
    pipe = ContentPipeline(root_dir=args.root_dir)
    try:
        if args.cmd == "create-topic":
            out = pipe.create_topic(args.topic_id, title=args.title, team_id=args.team_id, stage=args.stage)
        elif args.cmd == "approve-for-hark":
            out = pipe.set_stage(args.topic_id, "approved_for_hark")
        elif args.cmd == "list":
            out = pipe.list_topics(stage=args.stage, limit=args.limit)
        elif args.cmd == "get":
            out = pipe.get_topic(args.topic_id)
        elif args.cmd == "set-stage":
            out = pipe.set_stage(args.topic_id, args.stage)
        elif args.cmd == "sync-drive":
            out = _cli_sync_drive(args.topic_id, pipe.root_real)
        else:
            raise PipelineError(400, "INVALID_CMD", f"Unknown command: {args.cmd}")
    except Exception as exc:
        print(json.dumps({"ok": False, "error": getattr(exc, "error_code", "ERROR"), "message": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
