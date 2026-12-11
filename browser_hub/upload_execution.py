"""Guarded Playwright-shaped upload execution (stdlib only; no browser launch).

Callers own authentication and live session checks. ``guard`` is synchronous and
must reject stale owner, generation, takeover, tab and navigation identities.
It runs before/after every browser await and before any policy file access.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
import time
from typing import Any

from .upload_policy import UploadError, validate_upload_request

CHOOSER_TTL_SECONDS = 120.0
MAX_PENDING_CHOOSERS = 32


class ChooserStore:
    """Bound, TTL-limited single-use capabilities, serialized at consumption."""

    def __init__(self, entries: dict[str, dict[str, Any]] | None = None, *,
                 lock: asyncio.Lock | None = None, ttl: float = CHOOSER_TTL_SECONDS,
                 cap: int = MAX_PENDING_CHOOSERS) -> None:
        self.entries = entries if entries is not None else {}
        self.lock = lock if lock is not None else asyncio.Lock()
        self.ttl = ttl
        self.cap = cap

    def prune(self) -> None:
        now = time.monotonic()
        for key, entry in list(self.entries.items()):
            if now - entry.get("created_ts", 0.0) >= self.ttl:
                self.entries.pop(key, None)

    def register(self, key: str, chooser: Any, binding: tuple[Any, ...]) -> None:
        self.prune()
        if key in self.entries or len(self.entries) >= self.cap:
            raise UploadError("UPLOAD_LIMIT_EXCEEDED")
        self.entries[key] = {"chooser": chooser, "binding": binding,
                             "created_ts": time.monotonic()}

    async def claim(self, key: str, binding: tuple[Any, ...], guard: Callable[[], None]) -> Any:
        guard()
        async with self.lock:
            guard()
            self.prune()
            entry = self.entries.get(key)
            if not entry or entry.get("binding") != binding:
                raise UploadError("UPLOAD_CHOOSER_INVALID")
            # Consume before the first browser await; failures never restore it.
            return self.entries.pop(key)["chooser"]


async def _checked(awaitable: Any, guard: Callable[[], None]) -> Any:
    # The coroutine has not run until awaited; always verify immediately first.
    try:
        guard()
    except BaseException:
        close = getattr(awaitable, "close", None)
        if callable(close):
            close()
        raise
    result = await awaitable
    guard()
    return result


async def execute_upload(page: Any, request: dict[str, Any], *, policy: Any,
                         guard: Callable[[], None], chooser_store: ChooserStore | None = None,
                         binding: tuple[Any, ...] = (), timeout_ms: int = 10000,
                         lease_manager: Any = None, lease_scope: tuple[Any, ...] = (),
                         lease_ttl_seconds: float | None = None,
                         lease_out: list[Any] | None = None) -> dict[str, Any]:
    """Set files on one verified input or consume exactly one native chooser.

    Never starts/stops a browser, switches tabs, releases takeover, interprets
    arbitrary scripts, or returns browser results (which may contain paths).
    Staged snapshots are held under an explicit lease committed only after the
    post-commit guard succeeds, and revoked immediately on any failure.
    """
    data = validate_upload_request(request)
    guard()
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 30000:
        raise UploadError("INVALID_ARGUMENT")
    if not data.get("chooser_id"):
        policy.preflight(data["files"])
        guard()
    target = None
    chooser = None
    try:
        if data.get("selector"):
            locator = page.locator(data["selector"])
            if await _checked(locator.count(), guard) != 1:
                raise UploadError("UPLOAD_TARGET_INVALID")
            target = await _checked(locator.element_handle(), guard)
            if target is None:
                raise UploadError("UPLOAD_TARGET_INVALID")
            info = await _checked(target.evaluate(
                "el => ({file: el.tagName === 'INPUT' && el.type === 'file' && el.isConnected, multiple: el.multiple === true})"
            ), guard)
            if not isinstance(info, dict) or info.get("file") is not True:
                raise UploadError("UPLOAD_TARGET_INVALID")
            multiple = info.get("multiple") is True
        elif data.get("chooser_id"):
            if chooser_store is None:
                raise UploadError("UPLOAD_CHOOSER_INVALID")
            chooser = await _checked(chooser_store.claim(data["chooser_id"], binding, guard), guard)
            policy.preflight(data["files"])
            guard()
            multiple = chooser.is_multiple() is True
        else:
            trigger = page.locator(data["trigger_selector"])
            if await _checked(trigger.count(), guard) != 1:
                raise UploadError("UPLOAD_TARGET_INVALID")
            # Install the native chooser expectation BEFORE triggering the click.
            expectation = page.expect_file_chooser(timeout=timeout_ms)
            guard()
            pending = await expectation.__aenter__()
            try:
                guard()
                await _checked(trigger.click(timeout=timeout_ms), guard)
            except BaseException as exc:
                # Exit removes listeners even when guard failed/caller cancelled.
                await expectation.__aexit__(type(exc), exc, exc.__traceback__)
                raise
            await _checked(expectation.__aexit__(None, None, None), guard)
            chooser = await _checked(pending.value, guard)
            multiple = chooser.is_multiple() is True
        if len(data["files"]) > 1 and not multiple:
            raise UploadError("UPLOAD_MULTIPLE_NOT_ALLOWED")
        # Flush dispatch before content reads (native chooser metadata may be
        # cached), then again after the synchronous snapshot copy before commit.
        await _checked(page.wait_for_timeout(0), guard)
        if hasattr(policy, "acquire_lease"):
            lease = policy.acquire_lease(
                data["files"],
                manager=lease_manager,
                scope=lease_scope,
                ttl_seconds=lease_ttl_seconds,
            )
            try:
                paths = list(lease.paths)
                await _checked(page.wait_for_timeout(0), guard)
                if chooser is not None:
                    await _checked(chooser.set_files(paths, timeout=timeout_ms), guard)
                else:
                    await _checked(target.set_input_files(paths, timeout=timeout_ms), guard)
                guard()
                lease.commit()
                if lease_out is not None:
                    lease_out.append(lease)
            except BaseException:
                lease.revoke()
                raise
        else:
            with policy.snapshot(data["files"]) as paths:
                await _checked(page.wait_for_timeout(0), guard)
                if chooser is not None:
                    await _checked(chooser.set_files(paths, timeout=timeout_ms), guard)
                else:
                    await _checked(target.set_input_files(paths, timeout=timeout_ms), guard)
            guard()
        return {"ok": True, "count": len(data["files"])}
    except UploadError:
        raise
    except asyncio.CancelledError:
        raise
    except Exception:
        # Never expose driver exception text: it often echoes paths/selectors.
        raise UploadError("UPLOAD_FAILED") from None


class SyncChooserStore:
    """Producer-local synchronous, bounded, single-use chooser capabilities."""

    def __init__(self, *, ttl: float = CHOOSER_TTL_SECONDS,
                 cap: int = MAX_PENDING_CHOOSERS) -> None:
        import threading
        self.entries: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()
        self.ttl, self.cap = ttl, cap

    def prune(self) -> None:
        now = time.monotonic()
        for key, value in list(self.entries.items()):
            if now - value["created_ts"] >= self.ttl:
                self.entries.pop(key, None)

    def register(self, key: str, chooser: Any, binding: tuple[Any, ...]) -> None:
        with self.lock:
            self.prune()
            if len(self.entries) >= self.cap or key in self.entries:
                raise UploadError("UPLOAD_LIMIT_EXCEEDED")
            self.entries[key] = {"chooser": chooser, "binding": binding,
                                 "created_ts": time.monotonic()}

    def claim(self, key: str, binding: tuple[Any, ...], guard: Callable[[], None]) -> Any:
        guard()
        with self.lock:
            guard()
            self.prune()
            entry = self.entries.get(key)
            if not entry or entry["binding"] != binding:
                raise UploadError("UPLOAD_CHOOSER_INVALID")
            return self.entries.pop(key)["chooser"]


def execute_upload_sync(page: Any, request: dict[str, Any], *, policy: Any,
                        guard: Callable[[], None], chooser_store: SyncChooserStore | None = None,
                        binding: tuple[Any, ...] = (), timeout_ms: int = 10000,
                        lease_manager: Any = None, lease_scope: tuple[Any, ...] = (),
                        lease_ttl_seconds: float | None = None,
                        lease_out: list[Any] | None = None) -> dict[str, Any]:
    """Sync producer equivalent; never drives a new event loop or launches a browser."""
    data = validate_upload_request(request)
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 30000:
        raise UploadError("INVALID_ARGUMENT")

    def checked(call: Callable[[], Any]) -> Any:
        guard()
        value = call()
        guard()
        return value

    guard()
    target = chooser = None
    try:
        if data.get("chooser_id"):
            if chooser_store is None:
                raise UploadError("UPLOAD_CHOOSER_INVALID")
            chooser = chooser_store.claim(data["chooser_id"], binding, guard)
        guard()
        policy.preflight(data["files"])
        guard()
        if data.get("selector"):
            locator = page.locator(data["selector"])
            if checked(locator.count) != 1:
                raise UploadError("UPLOAD_TARGET_INVALID")
            target = checked(locator.element_handle)
            if target is None:
                raise UploadError("UPLOAD_TARGET_INVALID")
            info = checked(lambda: target.evaluate(
                "el => ({file: el.tagName === 'INPUT' && el.type === 'file' && el.isConnected, multiple: el.multiple === true})"
            ))
            if not isinstance(info, dict) or info.get("file") is not True:
                raise UploadError("UPLOAD_TARGET_INVALID")
            multiple = info.get("multiple") is True
        elif data.get("chooser_id"):
            multiple = checked(chooser.is_multiple) is True
        else:
            trigger = page.locator(data["trigger_selector"])
            if checked(trigger.count) != 1:
                raise UploadError("UPLOAD_TARGET_INVALID")
            guard()
            policy.preflight(data["files"])
            guard()
            expectation = page.expect_file_chooser(timeout=timeout_ms)
            guard()
            pending = expectation.__enter__()
            try:
                guard()
                checked(lambda: trigger.click(timeout=timeout_ms))
            except BaseException as exc:
                expectation.__exit__(type(exc), exc, exc.__traceback__)
                raise
            checked(lambda: expectation.__exit__(None, None, None))
            chooser = checked(lambda: pending.value)
            multiple = checked(chooser.is_multiple) is True
        if len(data["files"]) > 1 and not multiple:
            raise UploadError("UPLOAD_MULTIPLE_NOT_ALLOWED")
        # Sync Playwright dispatches pending navigation/close events only while
        # the dispatcher runs. Pump after metadata denial checks, before content.
        checked(lambda: page.wait_for_timeout(0))
        guard()
        if hasattr(policy, "acquire_lease"):
            lease = policy.acquire_lease(
                data["files"],
                manager=lease_manager,
                scope=lease_scope,
                ttl_seconds=lease_ttl_seconds,
            )
            try:
                paths = list(lease.paths)
                # Copying is synchronous; drain events that arrived during snapshot.
                checked(lambda: page.wait_for_timeout(0))
                guard()
                if chooser is not None:
                    checked(lambda: chooser.set_files(paths, timeout=timeout_ms))
                else:
                    checked(lambda: target.set_input_files(paths, timeout=timeout_ms))
                guard()
                lease.commit()
                if lease_out is not None:
                    lease_out.append(lease)
            except BaseException:
                lease.revoke()
                raise
        else:
            with policy.snapshot(data["files"]) as paths:
                # Copying is synchronous; drain events that arrived during snapshot.
                checked(lambda: page.wait_for_timeout(0))
                guard()
                if chooser is not None:
                    checked(lambda: chooser.set_files(paths, timeout=timeout_ms))
                else:
                    checked(lambda: target.set_input_files(paths, timeout=timeout_ms))
            guard()
        return {"ok": True, "count": len(data["files"])}
    except UploadError:
        raise
    except Exception:
        raise UploadError("UPLOAD_FAILED") from None
