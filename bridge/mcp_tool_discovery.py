"""Pure-stdlib local BM25 MCP tool discovery and atomic revealed-state store.

Zero LLM calls, zero network calls, zero third-party dependencies.
Maintains identical tokenization, BM25 scoring, input validation, and hardened
persistence semantics with `browser_hub/tool_discovery.py`.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path
from typing import Any, Collection, Mapping, Sequence

SEARCH_TOOL_NAME = "search_tools"

DEFAULT_TOP_K = 5
MAX_TOP_K = 20
MAX_QUERY_CHARS = 512
MAX_TOKENIZE_CHARS = 4096
MAX_SESSION_ID_CHARS = 256
MAX_ACTOR_ID_CHARS = 128
MAX_TOOL_NAME_CHARS = 128
MAX_REVEALED_TOOLS = 128
MAX_STATE_FILE_BYTES = 65536  # 64 KiB
STATE_SCHEMA_VERSION = 1

BM25_K1 = 1.5
BM25_B = 0.75

_VALID_TOOL_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_ALLOWED_SEARCH_ARGS: frozenset[str] = frozenset({"query", "top_k"})
_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})

SEARCH_TOOLS_DEFINITION: dict[str, Any] = {
    "name": SEARCH_TOOL_NAME,
    "description": (
        "Search currently authorized MCP tools locally with BM25 keyword matching "
        "(English snake_case/camelCase/kebab-case and Chinese) and reveal matching tools "
        "in subsequent tools/list responses."
    ),
    "inputSchema": {
        "type": "object",
        "required": ["query"],
        "properties": {
            "query": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_QUERY_CHARS,
                "description": "Search keywords describing the desired tool (English or Chinese).",
            },
            "top_k": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_TOP_K,
                "default": DEFAULT_TOP_K,
                "description": "Maximum number of matching tools to return and reveal (1-20).",
            },
        },
        "additionalProperties": False,
    },
}


def is_lazy_mode_value(raw: str | None) -> bool:
    """Return True when an explicit env/config flag enables lazy tool discovery."""
    val = str(raw or "").strip().lower()
    return val in _TRUTHY_VALUES or val == "lazy"


def _has_control_chars(text: str) -> bool:
    """Linear O(n) check rejecting C0 control characters (including \\x00, \\r, \\n) and DEL."""
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return True
    return False


def _is_cjk(ch: str) -> bool:
    code = ord(ch)
    return (0x4E00 <= code <= 0x9FFF) or (0x3400 <= code <= 0x4DBF)


def _is_ascii_alnum(ch: str) -> bool:
    code = ord(ch)
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_upper(ch: str) -> bool:
    code = ord(ch)
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(ch: str) -> bool:
    code = ord(ch)
    return 0x61 <= code <= 0x7A


def _emit_cjk_tokens(run: list[str], out: list[str]) -> None:
    if not run:
        return
    # Unigrams
    out.extend(run)
    # Bigrams
    if len(run) >= 2:
        for i in range(len(run) - 1):
            out.append(run[i] + run[i + 1])
    run.clear()


def tokenize(text: str) -> list[str]:
    """Single-pass linear tokenizer for English identifiers and Chinese n-grams (zero ReDoS).

    Handles:
    - `snake_case`, `kebab-case`, `camelCase`, `PascalCase`, and acronyms (`HTTPServer` -> `http`, `server`).
    - CJK Unified Ideographs via unigrams and bigrams (`上传文件` -> `上`, `传`, `文`, `件`, `上传`, `传文`, `文件`).
    - Guaranteed O(n) runtime bounded by `MAX_TOKENIZE_CHARS`.
    """
    if not isinstance(text, str) or not text:
        return []
    bounded = text[:MAX_TOKENIZE_CHARS]
    n = len(bounded)
    tokens: list[str] = []
    ascii_buf: list[str] = []
    cjk_buf: list[str] = []

    def _flush_ascii() -> None:
        if ascii_buf:
            tokens.append("".join(ascii_buf).lower())
            ascii_buf.clear()

    for i in range(n):
        ch = bounded[i]
        if _is_cjk(ch):
            _flush_ascii()
            cjk_buf.append(ch)
            continue

        if _is_ascii_alnum(ch):
            _emit_cjk_tokens(cjk_buf, tokens)
            if ascii_buf:
                prev = bounded[i - 1]
                # Split lower/digit -> upper (e.g. browserSet -> browser, Set)
                if _is_ascii_upper(ch) and not _is_ascii_upper(prev) and _is_ascii_alnum(prev):
                    _flush_ascii()
                # Split acronym -> word (e.g. HTTPServer -> HTTP, Server)
                elif (
                    _is_ascii_upper(ch)
                    and _is_ascii_upper(prev)
                    and i + 1 < n
                    and _is_ascii_lower(bounded[i + 1])
                ):
                    _flush_ascii()
            ascii_buf.append(ch)
            continue

        _flush_ascii()
        _emit_cjk_tokens(cjk_buf, tokens)

    _flush_ascii()
    _emit_cjk_tokens(cjk_buf, tokens)
    return tokens


def validate_session_id(raw: Any) -> str:
    """Validate and normalize an MCP session ID (rejects control chars & excessive length)."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("session_id must be a string")
    if _has_control_chars(raw):
        raise ValueError("session_id must not contain control characters")
    cleaned = raw.strip()
    if len(cleaned) > MAX_SESSION_ID_CHARS:
        raise ValueError(f"session_id exceeds maximum length of {MAX_SESSION_ID_CHARS} characters")
    return cleaned


def build_scope_key(actor_id: str, session_id: str = "") -> str:
    """Bind actor identity and normalized session ID into a fixed-length SHA-256 scope key.

    Using `\\0` (explicitly forbidden in both inputs) as the delimiter prevents collisions,
    and emitting strictly 64 lowercase hex characters prevents any path traversal.
    """
    if not isinstance(actor_id, str):
        raise ValueError("actor_id must be a string")
    if _has_control_chars(actor_id):
        raise ValueError("actor_id must not contain control characters")
    norm_actor = actor_id.strip().lower()
    if not norm_actor:
        raise ValueError("actor_id must not be empty")
    if len(norm_actor) > MAX_ACTOR_ID_CHARS:
        raise ValueError(f"actor_id exceeds maximum length of {MAX_ACTOR_ID_CHARS} characters")
    norm_session = validate_session_id(session_id)
    digest = hashlib.sha256(f"{norm_actor}\0{norm_session}".encode("utf-8")).hexdigest()
    return digest


def validate_search_args(args: Any) -> tuple[str, int]:
    """Strictly validate `search_tools` arguments (`additionalProperties: false`, fail-closed)."""
    if not isinstance(args, dict):
        raise ValueError("search_tools arguments must be a JSON object")

    unknown = sorted(str(k) for k in args.keys() if k not in _ALLOWED_SEARCH_ARGS)
    if unknown:
        raise ValueError(f"Unknown argument(s) not allowed by search_tools schema: {', '.join(unknown)}")

    if "query" not in args:
        raise ValueError("Missing required argument: 'query'")
    raw_query = args["query"]
    if not isinstance(raw_query, str):
        raise ValueError("Argument 'query' must be a string")
    if _has_control_chars(raw_query):
        raise ValueError("Argument 'query' must not contain control characters")
    if len(raw_query) > MAX_QUERY_CHARS:
        raise ValueError(f"Argument 'query' exceeds maximum length of {MAX_QUERY_CHARS} characters")
    query = raw_query.strip()
    if not query:
        raise ValueError("Argument 'query' must not be empty")

    if "top_k" not in args:
        top_k = DEFAULT_TOP_K
    else:
        raw_k = args["top_k"]
        if isinstance(raw_k, bool) or not isinstance(raw_k, int):
            raise ValueError("Argument 'top_k' must be an integer")
        if raw_k < 1:
            raise ValueError("Argument 'top_k' must be >= 1")
        if raw_k > MAX_TOP_K:
            raise ValueError(f"Argument 'top_k' exceeds maximum of {MAX_TOP_K}")
        top_k = raw_k

    return query, top_k


def _extract_tool_param_names(schema: Mapping[str, Any]) -> str:
    input_schema = schema.get("inputSchema")
    if not isinstance(input_schema, Mapping):
        return ""
    props = input_schema.get("properties")
    if not isinstance(props, Mapping):
        return ""
    return " ".join(str(k) for k in props.keys() if isinstance(k, str))


def _extract_compound_groups(bounded_query: str) -> list[list[str]]:
    """Return sub-token AND-groups for compound ASCII identifiers (snake/kebab/camelCase).

    When a query explicitly contains an identifier like `team_dispatch`, `host_exec`,
    `set-input-files`, or `browserSetInputFiles`, requiring all constituent ASCII sub-tokens
    prevents unrelated tools that share only a generic prefix/word (e.g. `team` in
    `team_roster` or `dispatch` in `group_say`'s description) from producing false matches.
    """
    groups: list[list[str]] = []
    for part in bounded_query.split():
        if not part:
            continue
        if any(_is_cjk(ch) for ch in part):
            continue
        sub_tokens = list(dict.fromkeys(tokenize(part)))
        if len(sub_tokens) >= 2:
            groups.append(sub_tokens)
    return groups


class BM25ToolIndex:
    """Deterministic Okapi BM25 index built strictly over the caller's permitted tools.

    Because `N`, `avgdl`, `df`, and `idf` are derived exclusively from the supplied
    `tools` sequence, adding or removing unauthorized tools outside that subset
    cannot affect any score, IDF value, or match count (zero side-channel).
    """

    def __init__(
        self,
        tools: Sequence[Mapping[str, Any]],
        *,
        aliases: Mapping[str, str] | None = None,
        k1: float = BM25_K1,
        b: float = BM25_B,
    ) -> None:
        self.k1 = float(k1)
        self.b = float(b)
        self._docs: list[dict[str, Any]] = []
        self._df: dict[str, int] = {}
        self._idf: dict[str, float] = {}

        alias_map = aliases if isinstance(aliases, Mapping) else {}
        seen_names: set[str] = set()

        for tool in tools:
            if not isinstance(tool, Mapping):
                continue
            name = str(tool.get("name") or "").strip()
            if not name or name == SEARCH_TOOL_NAME or name in seen_names:
                continue
            seen_names.add(name)
            desc = str(tool.get("description") or "").strip()
            alias_text = str(alias_map.get(name) or "").strip()
            param_text = _extract_tool_param_names(tool)

            name_tokens = tokenize(name)
            # Weight tool name 3x inside standard BM25 TF without altering IDF semantics.
            doc_tokens = (
                name_tokens
                + name_tokens
                + name_tokens
                + tokenize(desc)
                + tokenize(alias_text)
                + tokenize(param_text)
            )
            tf: dict[str, int] = {}
            for tok in doc_tokens:
                tf[tok] = tf.get(tok, 0) + 1
            for tok in tf.keys():
                self._df[tok] = self._df.get(tok, 0) + 1

            self._docs.append(
                {
                    "name": name,
                    "description": desc,
                    "tf": tf,
                    "dl": len(doc_tokens),
                }
            )

        self._corpus_size = len(self._docs)
        if self._corpus_size > 0:
            total_dl = sum(d["dl"] for d in self._docs)
            self._avgdl = total_dl / self._corpus_size if total_dl > 0 else 1.0
            for tok, df in self._df.items():
                # BM25+ / Lucene non-negative IDF keeps tiny corpora (e.g. 2 tools) positive.
                self._idf[tok] = math.log((self._corpus_size - df + 0.5) / (df + 0.5) + 1.0)
        else:
            self._avgdl = 1.0

    @property
    def corpus_size(self) -> int:
        return self._corpus_size

    def idf(self, term: str) -> float:
        """Return IDF weight for a tokenized term within the permitted corpus only."""
        return self._idf.get(term, 0.0)

    def search(self, query: str, *, top_k: int = DEFAULT_TOP_K) -> dict[str, Any]:
        """Score permitted tools against `query` in deterministic `(-score, name)` order."""
        if not isinstance(query, str):
            raise ValueError("query must be a string")
        if isinstance(top_k, bool) or not isinstance(top_k, int):
            raise ValueError("top_k must be an integer")
        bounded_k = max(1, min(top_k, MAX_TOP_K))
        bounded_query = query[:MAX_QUERY_CHARS]
        if not bounded_query.strip() or self._corpus_size == 0:
            return {
                "matches": [],
                "total_matches": 0,
                "corpus_size": self._corpus_size,
            }

        raw_q_tokens = tokenize(bounded_query)
        q_tokens = list(dict.fromkeys(raw_q_tokens))
        if not q_tokens:
            return {
                "matches": [],
                "total_matches": 0,
                "corpus_size": self._corpus_size,
            }

        compound_groups = _extract_compound_groups(bounded_query)
        scored: list[tuple[float, str, str]] = []
        k1 = self.k1
        b = self.b
        avgdl = self._avgdl

        for doc in self._docs:
            tf_map = doc["tf"]
            if compound_groups and not all(
                all(sub in tf_map for sub in grp) for grp in compound_groups
            ):
                continue
            dl = doc["dl"]
            denom_norm = k1 * (1.0 - b + b * (dl / avgdl))
            score = 0.0
            for tok in q_tokens:
                tf = tf_map.get(tok)
                if not tf:
                    continue
                idf_val = self._idf.get(tok, 0.0)
                score += idf_val * (tf * (k1 + 1.0)) / (tf + denom_norm)
            if score > 0.0:
                scored.append((round(score, 6), doc["name"], doc["description"]))

        # Deterministic sort: score descending, tool name ascending.
        scored.sort(key=lambda item: (-item[0], item[1]))
        total_matches = len(scored)
        matches = [
            {"name": name, "description": desc, "score": sc}
            for sc, name, desc in scored[:bounded_k]
        ]
        return {
            "matches": matches,
            "total_matches": total_matches,
            "corpus_size": self._corpus_size,
        }


def _assert_no_symlink_ancestors(path: Path) -> None:
    abs_str = os.path.abspath(str(path))
    parts = Path(abs_str).parts
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing symlink path component: {cur}")


def _ensure_private_dir(state_dir: Path, *, create: bool) -> Path | None:
    abs_dir = Path(os.path.abspath(str(state_dir.expanduser())))
    _assert_no_symlink_ancestors(abs_dir)

    if os.path.lexists(abs_dir):
        st = os.lstat(abs_dir)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing symlink state directory: {abs_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Refusing non-directory state path: {abs_dir}")
        if stat.S_IMODE(st.st_mode) & 0o077 != 0:
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise PermissionError(f"Insecure state directory permissions on {abs_dir}")
            if create:
                os.chmod(abs_dir, 0o700)
        return abs_dir

    if not create:
        return None

    abs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(abs_dir, 0o700)
    st = os.lstat(abs_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"State directory check failed after creation: {abs_dir}")
    return abs_dir


def _assert_safe_existing_file(path: Path, *, label: str = "state file") -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular {label}: {path}")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077 != 0:
        raise PermissionError(f"Refusing insecure {label} permissions ({oct(mode)}): must be 0600")
    return st


def _sanitize_revealed_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if len(out) >= MAX_REVEALED_TOOLS:
            break
        if not isinstance(item, str):
            continue
        if len(item) > MAX_TOOL_NAME_CHARS or _has_control_chars(item):
            continue
        if not _VALID_TOOL_NAME_RE.fullmatch(item):
            continue
        if item == SEARCH_TOOL_NAME or item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


class RevealedToolStore:
    """Hardened, scoped, atomic persistence for revealed MCP tool names.

    Security invariants:
    - Each `(actor_id, session_id)` maps to `<state_dir>/<sha256(actor + '\\0' + session)>.json`.
    - Parent directory is created with mode `0700` and checked against symlink components.
    - Reads use `O_NOFOLLOW | O_NONBLOCK` + `fstat` (rejects symlinks, FIFOs, loose perms).
    - Corrupt JSON, non-dict roots, or oversized (>64 KiB) files safely degrade to empty set.
    - Writes verify existing target is not a symlink/FIFO/loose-mode, write to a same-directory
      `0600` temp file with `O_CREAT | O_EXCL | O_NOFOLLOW`, `fsync`, and atomically `os.replace`.
    - Every load/save intersects strictly with the caller's current `permitted_tools`.
    """

    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(os.path.abspath(str(Path(state_dir).expanduser())))
        self._lock = threading.Lock()
        self.last_load_status = "ok"

    def _path_for_scope(self, scope_key: str) -> Path:
        if not isinstance(scope_key, str) or len(scope_key) != 64:
            raise ValueError("Invalid scope_key format")
        for ch in scope_key:
            if ch not in "0123456789abcdef":
                raise ValueError("Invalid scope_key format")
        return self.state_dir / f"{scope_key}.json"

    def _lock_path(self) -> Path:
        return self.state_dir / ".discovery.lock"

    def _read_raw_unlocked(self, path: Path, scope_key: str) -> list[str]:
        try:
            checked_dir = _ensure_private_dir(self.state_dir, create=False)
        except PermissionError:
            self.last_load_status = "unsafe_dir"
            return []
        if checked_dir is None:
            self.last_load_status = "missing"
            return []

        try:
            _assert_safe_existing_file(path, label="discovery state file")
        except PermissionError:
            self.last_load_status = "unsafe_file"
            return []

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            self.last_load_status = "missing"
            return []
        except OSError:
            self.last_load_status = "unsafe_file"
            return []

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                self.last_load_status = "unsafe_file"
                return []
            if stat.S_IMODE(st.st_mode) & 0o077 != 0:
                self.last_load_status = "unsafe_file"
                return []
            if st.st_size > MAX_STATE_FILE_BYTES:
                self.last_load_status = "oversized"
                return []
            chunks: list[bytes] = []
            total = 0
            while total <= MAX_STATE_FILE_BYTES:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STATE_FILE_BYTES:
                    self.last_load_status = "oversized"
                    return []
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        except OSError:
            self.last_load_status = "read_error"
            return []
        finally:
            os.close(fd)

        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.last_load_status = "corrupt_json"
            return []

        if not isinstance(data, dict):
            self.last_load_status = "invalid_root"
            return []

        stored_scope = data.get("scope_key")
        if stored_scope is not None and stored_scope != scope_key:
            self.last_load_status = "scope_mismatch"
            return []

        self.last_load_status = "ok"
        return _sanitize_revealed_list(data.get("revealed"))

    def load_revealed(
        self,
        scope_key: str,
        permitted_tools: Collection[str],
        *,
        strict: bool = False,
    ) -> list[str]:
        """Load revealed tools for `scope_key`, strictly intersected with `permitted_tools`."""
        path = self._path_for_scope(scope_key)
        permitted_set = {t for t in permitted_tools if isinstance(t, str)}
        if not permitted_set:
            return []

        with self._lock:
            if strict:
                checked_dir = _ensure_private_dir(self.state_dir, create=False)
                if checked_dir is not None:
                    _assert_safe_existing_file(path, label="discovery state file")
            raw_names = self._read_raw_unlocked(path, scope_key)

        return [name for name in raw_names if name in permitted_set]

    def _write_atomic_unlocked(self, path: Path, scope_key: str, names: list[str]) -> list[str]:
        _ensure_private_dir(self.state_dir, create=True)
        # Fail-closed before creating temp files or touching locks if target is unsafe.
        _assert_safe_existing_file(path, label="discovery state file")

        clean_names = sorted(set(_sanitize_revealed_list(names)))[:MAX_REVEALED_TOOLS]
        payload = {
            "version": STATE_SCHEMA_VERSION,
            "scope_key": scope_key,
            "revealed": clean_names,
            "updated_at": round(time.time(), 3),
        }
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_STATE_FILE_BYTES:
            raise ValueError("Discovery state exceeds maximum allowed size")

        tmp_path = self.state_dir / f".{scope_key}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_path, create_flags, 0o600)
        try:
            view = memoryview(encoded)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write while persisting discovery state")
                written += n
            os.fchmod(fd, 0o600)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        os.close(fd)

        try:
            os.replace(tmp_path, path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return clean_names

    def reveal_tools(
        self,
        scope_key: str,
        new_tool_names: Sequence[str],
        permitted_tools: Collection[str],
    ) -> tuple[list[str], list[str]]:
        """Atomically persist newly revealed permitted tools; return `(all_revealed, newly_revealed)`."""
        path = self._path_for_scope(scope_key)
        permitted_set = {t for t in permitted_tools if isinstance(t, str) and t != SEARCH_TOOL_NAME}
        if not permitted_set:
            return [], []

        with self._lock:
            _ensure_private_dir(self.state_dir, create=True)
            # Check target file BEFORE acquiring/creating lock so symlink/FIFO fails closed cleanly.
            _assert_safe_existing_file(path, label="discovery state file")

            lock_path = self._lock_path()
            _assert_safe_existing_file(lock_path, label="discovery lock file")
            lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            lock_fd = os.open(lock_path, lock_flags, 0o600)
            try:
                st_lock = os.fstat(lock_fd)
                if not stat.S_ISREG(st_lock.st_mode):
                    raise PermissionError("Refusing non-regular discovery lock file")
                if stat.S_IMODE(st_lock.st_mode) & 0o077 != 0:
                    raise PermissionError("Refusing insecure discovery lock file permissions")
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    # Re-check target under lock to close TOCTOU window.
                    _assert_safe_existing_file(path, label="discovery state file")
                    existing_raw = self._read_raw_unlocked(path, scope_key)
                    existing_permitted = [n for n in existing_raw if n in permitted_set]
                    existing_set = set(existing_permitted)

                    newly: list[str] = []
                    for name in new_tool_names:
                        if not isinstance(name, str) or name not in permitted_set:
                            continue
                        if name in existing_set or name in newly:
                            continue
                        if len(existing_permitted) + len(newly) >= MAX_REVEALED_TOOLS:
                            break
                        newly.append(name)

                    if newly:
                        combined = self._write_atomic_unlocked(
                            path,
                            scope_key,
                            existing_permitted + newly,
                        )
                    else:
                        combined = sorted(existing_set)
                    return combined, newly
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
