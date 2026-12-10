"""Strict server-owned per-Team mirror policy (independent of legacy mirrors).

Only cooperative writers using policy_lock can linearize commits with effects.
Raw out-of-band file writes are unsupported for commit/send atomicity. Every
consumer must carry an immutable binding generation and revalidate at effects.
"""
from __future__ import annotations
import contextlib
import copy
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import threading
import uuid
from types import MappingProxyType
from typing import Any, Iterator, Mapping

# Bridge supports flat and package imports; keep one policy lock/cache identity.
sys.modules.setdefault("team_mirrors", sys.modules[__name__])
sys.modules.setdefault("bridge.team_mirrors", sys.modules[__name__])

MAX_CONFIG_BYTES = 1 << 20
MAX_RECORDS = 1024
_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_LOCAL = threading.RLock()
_DEPTH = threading.local()
_MODE_ROOTS: set[tuple[str, int, int]] = set()


def _slug(v: Any) -> bool:
    return isinstance(v, str) and _SLUG.fullmatch(v) is not None


def _identity(bot: Any, uid: Any) -> tuple[str, int] | None:
    if not _slug(bot) or type(uid) is not int or uid <= 0:
        return None
    return bot, uid


def _identities(raw: Any) -> frozenset[tuple[str, int]]:
    if not isinstance(raw, list) or len(raw) > MAX_RECORDS:
        raise ValueError("invalid ACL")
    result = set()
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"bot_key", "user_id"}:
            raise ValueError("invalid ACL")
        identity = _identity(item["bot_key"], item["user_id"])
        if identity is None:
            raise ValueError("invalid ACL")
        result.add(identity)
    return frozenset(result)


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _parts(path: Any) -> list[str]:
    path = os.fspath(path)
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path or len(path) > 4096:
        raise ValueError("unsafe path")
    parts = path.split("/")
    if ".." in parts or "." in parts:
        raise ValueError("unsafe path")
    return [p for p in parts if p]


def _open_dir(path: Any) -> int:
    parts = _parts(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _token(st: os.stat_result) -> tuple[int, ...]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _read(path: str) -> tuple[dict[str, Any], tuple[Any, ...]]:
    """Descriptor-relative, bounded, nonblocking, no-follow read of all parents."""
    parent = _open_dir(os.path.dirname(path))
    try:
        fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_CONFIG_BYTES:
                raise ValueError("unsafe document")
            data = bytearray()
            while len(data) <= MAX_CONFIG_BYTES:
                chunk = os.read(fd, min(65536, MAX_CONFIG_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(fd)
            current = os.stat(os.path.basename(path), dir_fd=parent, follow_symlinks=False)
            if len(data) > MAX_CONFIG_BYTES or _token(before) != _token(after) or _token(after) != _token(current):
                raise ValueError("unstable document")
            doc = json.loads(data, object_pairs_hook=_no_duplicates)
            if not isinstance(doc, dict):
                raise ValueError("invalid document")
            return doc, (_token(after), _hash(doc))
        finally:
            os.close(fd)
    finally:
        os.close(parent)


@contextlib.contextmanager
def policy_lock(bus_dir: Any) -> Iterator[None]:
    """Reentrant process + cross-process cooperative policy commit/effect lock."""
    root = "/" + "/".join(_parts(bus_dir))
    with _LOCAL:
        held = getattr(_DEPTH, "held", None)
        if held is None:
            held = _DEPTH.held = {}
        if root in held:
            held[root] += 1
            try:
                yield
            finally:
                held[root] -= 1
            return
        parent = _open_dir(root)
        try:
            fd = os.open(".team_mirrors.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("unsafe lock")
                fcntl.flock(fd, fcntl.LOCK_EX)
                held[root] = 1
                try:
                    yield
                finally:
                    held.pop(root, None)
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        finally:
            os.close(parent)


def _pair(record: Any) -> tuple[int, int | None] | None:
    if not isinstance(record, dict) or type(record.get("chat_id")) is not int or record["chat_id"] >= 0:
        return None
    tid = record.get("thread_id")
    if tid is not None and (type(tid) is not int or tid <= 0):
        return None
    return record["chat_id"], tid


def _retired_pairs(raw: Any) -> set[tuple[int, int | None]]:
    """Strict persisted deny targets; corruption must never restore legacy fallback."""
    if not isinstance(raw, list) or len(raw) > MAX_RECORDS:
        raise ValueError("invalid retired pairs")
    result = set()
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"chat_id", "thread_id"}:
            raise ValueError("invalid retired pair")
        pair = _pair(item)
        if pair is None or pair in result:
            raise ValueError("invalid retired pair")
        result.add(pair)
    return result


def _legacy_pairs(doc: dict[str, Any]) -> set[tuple[int, int | None]]:
    result = set()
    for key, prefix in (("mirror", "AGY_STUDIO_MIRROR"), ("federation_mirror", "AGY_STUDIO_FEDERATION_MIRROR")):
        raw_env = os.environ.get(prefix + "_CHAT_ID", "").strip()
        rec = doc.get(key)
        if raw_env:
            try:
                rec = {"chat_id": int(raw_env), "thread_id": int(os.environ.get(prefix + "_THREAD_ID", "") or 0) or None}
            except ValueError:
                rec = None
        if not isinstance(rec, dict) or rec.get("enabled") is False:
            continue
        # Match the existing legacy readers' integer-string compatibility.
        try:
            cid, tid = rec.get("chat_id"), rec.get("thread_id")
            if isinstance(cid, bool) or isinstance(tid, bool):
                continue
            cid = int(cid)
            tid = int(tid) if tid not in (None, "", 0, "0") else None
            if cid < 0 and (tid is None or tid > 0):
                result.add((cid, tid))
        except (ValueError, TypeError):
            continue
    return result


def _projects(source: Any) -> dict[str, str]:
    raw = source() if callable(source) else source
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}
    if isinstance(raw, (list, tuple)):
        return {p["id"]: p["workdir"] for p in raw if isinstance(p, dict) and isinstance(p.get("id"), str) and isinstance(p.get("workdir"), str)}
    raise ValueError("invalid whitelist")


def _defaults(raw: dict[str, Any], projects: dict[str, str]) -> tuple[str | None, str | None, tuple[Any, ...]]:
    project, workdir = raw.get("default_project"), raw.get("default_workdir")
    if project is None and workdir is None:
        return None, None, ()
    if not isinstance(project, str) or not _PROJECT.fullmatch(project) or project not in projects or not isinstance(workdir, str):
        raise ValueError("invalid defaults")
    root = projects[project]
    _parts(root)
    _parts(workdir)
    root = root.rstrip("/") or "/"
    workdir = workdir.rstrip("/") or "/"
    if os.path.commonpath((root, workdir)) != root:
        raise ValueError("invalid defaults")
    root_fd, target_fd = _open_dir(root), None
    try:
        target_fd = _open_dir(workdir)
        # Identity tokens detect path replacement even by an ordinary directory.
        rst, tst = os.fstat(root_fd), os.fstat(target_fd)
        return project, workdir, (root, (rst.st_dev, rst.st_ino), (tst.st_dev, tst.st_ino))
    finally:
        os.close(root_fd)
        if target_fd is not None:
            os.close(target_fd)


@dataclasses.dataclass(frozen=True)
class TeamMirrorBinding:
    team_id: str
    chat_id: int
    thread_id: int | None
    enabled: bool
    generation: str
    binding_generation: int
    members: frozenset[str]
    default_project: str | None
    default_workdir: str | None
    acl_read: frozenset[tuple[str, int]] = frozenset()
    acl_write: frozenset[tuple[str, int]] = frozenset()
    acl_admins: frozenset[tuple[str, int]] = frozenset()

    @property
    def project(self) -> str | None:
        return self.default_project

    @property
    def workdir(self) -> str | None:
        return self.default_workdir

    @property
    def bot_keys(self) -> frozenset[str]:
        return self.members

    def execution_allowed(self) -> bool:
        return bool(self.enabled and self.default_project and self.default_workdir)


@dataclasses.dataclass(frozen=True)
class TeamMirrorSnapshot:
    bus_dir: str
    bindings: Mapping[str, TeamMirrorBinding]
    generation: str
    errors: tuple[str, ...] = ()
    configured_team_ids: frozenset[str] = frozenset()
    configured_pairs: frozenset[tuple[int, int | None]] = frozenset()
    namespace_present: bool = False
    readable: bool = True
    global_admins: frozenset[tuple[str, int]] = frozenset()
    default_team_id: str = "default"
    _projects_source: Any = dataclasses.field(default=None, repr=False, compare=False)
    # True also includes conservative unknown (unsafe root/marker). This signal
    # is NOT an authorization grant; readable=False always denies all targets.
    activation_known: bool = True

    def canonical_team_id(self, team_id: Any) -> str | None:
        if not _slug(team_id):
            return None
        return self.default_team_id if team_id in ("default", "lobby") else team_id

    def for_team(self, team_id: Any, *, include_disabled: bool = False) -> TeamMirrorBinding | None:
        b = self.bindings.get(self.canonical_team_id(team_id))
        return b if b and (b.enabled or include_disabled) else None

    def for_pair(self, chat_id: Any, thread_id: Any = None, *, include_disabled: bool = False) -> TeamMirrorBinding | None:
        pair = _pair({"chat_id": chat_id, "thread_id": thread_id})
        if pair is None:
            return None
        found = [b for b in self.bindings.values() if (b.chat_id, b.thread_id) == pair and (b.enabled or include_disabled)]
        return found[0] if len(found) == 1 else None

    def global_admin(self, bot_key: Any, user_id: Any, action: str = "admin") -> bool:
        identity = _identity(bot_key, user_id)
        return bool(self.readable and identity and identity in self.global_admins)

    def allows(self, team_id: Any, bot_key: Any, user_id: Any, action: str = "read") -> bool:
        b = self.for_team(team_id)
        identity = _identity(bot_key, user_id)
        if not self.readable or b is None or identity is None:
            return False
        if self.global_admin(bot_key, user_id) or identity in b.acl_admins:
            return True
        if action == "read":
            return identity in b.acl_read or identity in b.acl_write
        if action in ("write", "send", "dispatch", "federation"):
            return identity in b.acl_write
        return False

    def execution_allowed(self, team_id: Any) -> bool:
        b = self.for_team(team_id)
        return bool(b and b.execution_allowed())

    def revalidate(self, binding: TeamMirrorBinding | str | None = None) -> bool:
        fresh = load_team_mirrors(self.bus_dir, projects=self._projects_source)
        if binding is None:
            return fresh.readable and fresh.generation == self.generation
        if isinstance(binding, str):
            return fresh.readable and fresh.generation == binding
        current = fresh.for_team(binding.team_id)
        return bool(fresh.readable and current and current.generation == binding.generation)

    @contextlib.contextmanager
    def guard(self, team_id: Any, bot_key: Any, user_id: Any, action: str = "write") -> Iterator[TeamMirrorBinding | None]:
        with policy_lock(self.bus_dir):
            fresh = load_team_mirrors(self.bus_dir, projects=self._projects_source)
            b, original = fresh.for_team(team_id), self.for_team(team_id)
            if not b or not original or b.generation != original.generation or not fresh.allows(team_id, bot_key, user_id, action):
                yield None
            else:
                yield b


def load_team_mirrors(bus_dir: Any, *, projects: Any = None) -> TeamMirrorSnapshot:
    root = "/" + "/".join(_parts(bus_dir))
    empty = MappingProxyType({})
    activation_known = True
    def failed() -> TeamMirrorSnapshot:
        return TeamMirrorSnapshot(root, empty, "unreadable", ("unavailable policy",), readable=False,
                                  _projects_source=projects, activation_known=activation_known)
    try:
        try:
            fd = _open_dir(root)
        except FileNotFoundError:
            # A never-created legacy bus has no policy to read. The descriptor
            # walk still rejects symlink/non-directory ancestors; do not use
            # exists(), which would confuse permission errors with absence.
            with _LOCAL:
                observed = any(key[0] == root for key in _MODE_ROOTS)
            if observed:
                return failed()
            return TeamMirrorSnapshot(root, empty, "legacy-absent", readable=True,
                                      _projects_source=projects, activation_known=False)
        try:
            root_stat = os.fstat(fd)
            root_key = (root, root_stat.st_dev, root_stat.st_ino)
        finally:
            os.close(fd)
        try:
            marker, _ = _read(os.path.join(root, ".team_mirrors.enabled"))
            if marker != {"enabled": True}:
                return failed()
            marked = True
        except FileNotFoundError:
            marked = False
        with _LOCAL:
            activation_known = marked or root_key in _MODE_ROOTS
        candidate = getattr(_DEPTH, "candidate", None)
        if candidate is not None and candidate[0] == root:
            doc, token = candidate[1], ()
        else:
            try:
                doc, token = _read(os.path.join(root, "team_config.json"))
            except FileNotFoundError:
                doc, token = {}, ()
        namespace = "team_mirrors" in doc
        if "team_mirror_retired_pairs" in doc and not namespace:
            activation_known = True
            return failed()
        # Sticky fail-closed policy activation: a reader never writes a marker.
        # Sanctioned writers persist one for process/restart independent safety.
        with _LOCAL:
            if namespace:
                activation_known = True
                _MODE_ROOTS.add(root_key)
            elif marked or root_key in _MODE_ROOTS:
                return failed()
        retired_pairs = _retired_pairs(doc.get("team_mirror_retired_pairs", []))
        records = doc.get("team_mirrors", {})
        if not isinstance(records, dict) or len(records) > MAX_RECORDS:
            return failed()
        try:
            fed, fed_token = _read(os.path.join(root, "federation", "teams.json"))
        except FileNotFoundError:
            fed, fed_token = {"teams": {}}, ()
        teams = fed.get("teams")
        if not isinstance(teams, dict) or len(teams) > MAX_RECORDS:
            return failed()
        teams = dict(teams)
        default_id = doc.get("default_team_id", "default")
        if not _slug(default_id) or default_id == "lobby":
            return failed()
        bots = doc.get("bots")
        if isinstance(bots, dict) and bots:
            # The custom registry cannot override the synthesized default.
            teams[default_id] = {"members": sorted(k for k in bots if _slug(k))}
        global_admins = _identities(doc.get("team_mirror_admins", []))
        whitelist = _projects(projects)
        revisions = doc.get("team_mirror_revisions", {})
        if not isinstance(revisions, dict):
            return failed()
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return failed()
    configured = frozenset(k for k in records if _slug(k))
    pairs = frozenset(retired_pairs | {p for raw in records.values() if (p := _pair(raw)) is not None})
    counts: dict[tuple[int, int | None], int] = {}
    for raw in records.values():
        pair = _pair(raw)
        if pair is not None:
            counts[pair] = counts.get(pair, 0) + 1
    reserved = _legacy_pairs(doc)
    bindings = {}
    errors = []
    for tid, raw in records.items():
        try:
            if not _slug(tid) or tid == "lobby" or tid in ("default",) and default_id != "default":
                raise ValueError("invalid Team")
            team = teams.get(tid)
            if not isinstance(team, dict) or not isinstance(raw, dict):
                raise ValueError("unknown Team")
            if "team_id" in team and team["team_id"] != tid:
                raise ValueError("invalid Team")
            if set(raw) - {"chat_id", "thread_id", "enabled", "binding_generation", "acl", "default_project", "default_workdir"}:
                raise ValueError("unknown fields")
            pair = _pair(raw)
            if pair is None or type(raw.get("enabled")) is not bool or counts.get(pair) != 1 or pair in reserved or pair in retired_pairs:
                raise ValueError("invalid target")
            revision = raw.get("binding_generation")
            if type(revision) is not int or revision <= 0 or revision > (1 << 63) - 1:
                raise ValueError("invalid generation")
            stored_revision = revisions.get(tid, revision)
            if type(stored_revision) is not int or stored_revision != revision:
                raise ValueError("invalid generation")
            acl = raw.get("acl")
            if not isinstance(acl, dict) or set(acl) - {"read", "write", "admins"}:
                raise ValueError("invalid ACL")
            read, write, admins = (_identities(acl.get(k, [])) for k in ("read", "write", "admins"))
            values = []
            for key in ("members", "co_leaders"):
                items = team.get(key, [])
                if not isinstance(items, list) or len(items) > MAX_RECORDS:
                    raise ValueError("invalid membership")
                values.extend(items)
            leader = team.get("leader_agent_id", "")
            if leader:
                values.append(leader)
            if any(not _slug(value) for value in values):
                raise ValueError("invalid membership")
            members = frozenset(values)
            project, workdir, path_token = _defaults(raw, whitelist)
            generation = _hash([tid, raw, team, revision, sorted(global_admins), project, workdir, path_token])
            bindings[tid] = TeamMirrorBinding(tid, pair[0], pair[1], raw["enabled"], generation, revision, members, project, workdir, read, write, admins)
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            errors.append("invalid Team binding")
    gen = _hash([token, fed_token, sorted((k, b.generation) for k, b in bindings.items())])
    return TeamMirrorSnapshot(root, MappingProxyType(bindings), gen, tuple(errors), configured, pairs, namespace, True, global_admins, default_id, projects, activation_known)


def _atomic_write(root: str, doc: dict[str, Any]) -> None:
    data = json.dumps(doc, sort_keys=True, indent=2).encode()
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError("oversized config")
    parent = _open_dir(root)
    name = ".team-config-" + uuid.uuid4().hex
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(name, "team_config.json", src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            try:
                os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                pass
    finally:
        os.close(parent)


def _mark_enabled(root: str) -> None:
    """Persist mode before config commit; failed commits remain safely closed."""
    parent = _open_dir(root)
    try:
        try:
            marker, _ = _read(os.path.join(root, ".team_mirrors.enabled"))
        except FileNotFoundError:
            fd = os.open(".team_mirrors.enabled", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            with os.fdopen(fd, "wb") as out:
                out.write(b'{"enabled": true}')
                out.flush()
                os.fsync(out.fileno())
            os.fsync(parent)
        else:
            if marker != {"enabled": True}:
                raise ValueError("invalid mode marker")
    finally:
        os.close(parent)


def _write(bus_dir: Any, team_id: str, record: Any, projects: Any, expected_generation: int | None) -> int:
    if not _slug(team_id) or team_id == "lobby":
        raise ValueError("invalid Team")
    root = "/" + "/".join(_parts(bus_dir))
    with policy_lock(root):
        try:
            doc, _ = _read(os.path.join(root, "team_config.json"))
        except FileNotFoundError:
            doc = {}
        records = doc.get("team_mirrors", {})
        revisions = doc.get("team_mirror_revisions", {})
        if not isinstance(records, dict) or not isinstance(revisions, dict):
            raise ValueError("invalid config")
        old = records.get(team_id)
        retired_pairs = _retired_pairs(doc.get("team_mirror_retired_pairs", []))
        old_pair = _pair(old)
        previous = revisions.get(team_id, old.get("binding_generation", 0) if isinstance(old, dict) else 0)
        if type(previous) is not int or previous < 0 or previous >= (1 << 63) - 1:
            raise ValueError("invalid revision")
        if expected_generation is not None and (type(expected_generation) is not int or previous != expected_generation):
            raise ValueError("generation conflict")
        revision = previous + 1
        if record is None:
            records.pop(team_id, None)
        elif isinstance(record, Mapping):
            clean = copy.deepcopy(dict(record))
            clean["binding_generation"] = revision
            records[team_id] = clean
        else:
            raise ValueError("invalid record")
        new_pair = _pair(records.get(team_id))
        if old_pair is not None and old_pair != new_pair:
            retired_pairs.add(old_pair)
        # Only a sanctioned, fully validated rebind may reclaim a retired pair.
        if record is not None and new_pair is not None:
            retired_pairs.discard(new_pair)
        if len(retired_pairs) > MAX_RECORDS:
            raise ValueError("too many retired pairs")
        doc["team_mirror_retired_pairs"] = [
            {"chat_id": pair[0], "thread_id": pair[1]}
            for pair in sorted(retired_pairs, key=lambda p: (p[0], p[1] or 0))
        ]
        doc["team_mirrors"] = records
        revisions[team_id] = revision
        doc["team_mirror_revisions"] = revisions
        # Validate before commit without any visible partial file: use the same
        # parser over a private candidate through internal override.
        if record is not None:
            candidate = _validate_candidate(root, doc, team_id, projects)
            if candidate is None:
                raise ValueError("invalid binding")
        _mark_enabled(root)
        _atomic_write(root, doc)
        return revision


def _validate_candidate(root: str, doc: dict[str, Any], tid: str, projects: Any) -> TeamMirrorBinding | None:
    # Reader injection is scoped to this thread, not a global monkeypatch.
    existing = getattr(_DEPTH, "candidate", None)
    _DEPTH.candidate = (root, doc)
    try:
        return load_team_mirrors(root, projects=projects).for_team(tid, include_disabled=True)
    finally:
        _DEPTH.candidate = existing


def set_team_mirror(bus_dir: Any, team_id: str, record: Mapping[str, Any], *, projects: Any = None, expected_generation: int | None = None) -> int:
    return _write(bus_dir, team_id, record, projects, expected_generation)


def delete_team_mirror(bus_dir: Any, team_id: str, *, expected_generation: int | None = None) -> int:
    return _write(bus_dir, team_id, None, None, expected_generation)


def revalidate(snapshot: TeamMirrorSnapshot, binding: TeamMirrorBinding | None = None) -> bool:
    return snapshot.revalidate(binding)

load = load_team_mirrors


def bump_team_mirror_revision(bus_dir: Any, team_id: str) -> int | None:
    """Fence a sanctioned Team mutation before commit (including deletions).

    Call under policy_lock *before* mutating registry. A failed registry write
    may conservatively revoke old work; a crash can never resurrect it.
    """
    if not _slug(team_id):
        raise ValueError("invalid Team")
    root = "/" + "/".join(_parts(bus_dir))
    with policy_lock(root):
        try:
            doc, _ = _read(os.path.join(root, "team_config.json"))
        except FileNotFoundError:
            return None
        if "team_mirrors" not in doc:
            return None
        records, revisions = doc.get("team_mirrors"), doc.get("team_mirror_revisions", {})
        if not isinstance(records, dict) or not isinstance(revisions, dict):
            raise ValueError("invalid policy")
        record = records.get(team_id)
        if record is None and team_id not in revisions:
            return None
        previous = revisions.get(team_id, record.get("binding_generation", 0) if isinstance(record, dict) else 0)
        if type(previous) is not int or not 0 <= previous < (1 << 63) - 1:
            raise ValueError("invalid revision")
        revision = previous + 1
        revisions[team_id] = revision
        doc["team_mirror_revisions"] = revisions
        if isinstance(record, dict):
            record["binding_generation"] = revision
        _mark_enabled(root)
        _atomic_write(root, doc)
        return revision


def load_project_whitelist(projects_dir: Any) -> dict[str, str]:
    """Read raw explicit project roots; no realpath laundering/host fallback.

    A malformed file is isolated. The whole directory is descriptor verified;
    each JSON document and each original root must have no symlink ancestors.
    """
    root = "/" + "/".join(_parts(projects_dir))
    result: dict[str, str] = {}
    duplicates = set()
    try:
        fd = _open_dir(root)
        try:
            entries = os.listdir(fd)
        finally:
            os.close(fd)
        if len(entries) > MAX_RECORDS:
            return {}
    except (OSError, ValueError, TypeError):
        return {}
    for name in sorted(entries):
        if not name.endswith(".json") or "/" in name:
            continue
        try:
            doc, _ = _read(os.path.join(root, name))
            pid = doc.get("id", name[:-5])
            if not isinstance(pid, str) or not _PROJECT.fullmatch(pid):
                continue
            workdir = doc.get("workdir")
            resources = doc.get("projectResources", {})
            if not isinstance(resources, dict):
                continue
            items = resources.get("resources", [])
            if not isinstance(items, list) or len(items) > MAX_RECORDS:
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                git = item.get("gitFolder", {})
                uri = item.get("folderUri") or (git.get("folderUri") if isinstance(git, dict) else None)
                if isinstance(uri, str) and uri.startswith("file://"):
                    workdir = uri[7:]
                    break
            if not isinstance(workdir, str):
                continue
            _parts(workdir)
            target = _open_dir(workdir)
            os.close(target)
            if pid in result or pid in duplicates:
                result.pop(pid, None)
                duplicates.add(pid)
                continue
            result[pid] = workdir.rstrip("/") or "/"
        except (OSError, ValueError, TypeError, RecursionError):
            continue
    return result
