"""Bounded, diskless Studio speech-to-text with OpenBao-only custom credentials.

URL/DNS validation and the pinned resolver share Gateway's security primitives;
STT tightens the policy to public addresses or explicit local Whisper loopback.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import uuid
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from .gateway_service import (
    _PinnedResolver,
    _is_blocked_ip,
    _normalized_url_origin,
    validate_gateway_base_url,
)
from .data_sources import redact_secrets_only
from .secrets_config_service import _write_json_0600_atomic, _read_regular_json_no_symlink

log = logging.getLogger(__name__)
MAX_AUDIO_BYTES = 10 * 1024 * 1024
MAX_MULTIPART_BYTES = MAX_AUDIO_BYTES + 128 * 1024
MAX_CONCURRENT_TRANSCRIBES = 4
QUEUE_WAIT_TIMEOUT_SEC = 2.0
CONNECT_TIMEOUT_SEC = 5.0
TOTAL_TIMEOUT_SEC = 30.0
MAX_RESPONSE_BYTES = 512 * 1024
MAX_CONFIG_BYTES = 32 * 1024
CHUNK_BYTES = 64 * 1024
ALLOWED_MIME = {
    "audio/webm",
    "audio/ogg",
    "audio/wav",
    "audio/mpeg",
    "audio/mp4",
    "audio/flac",
    "audio/x-wav",
    "audio/mp3",
    "video/webm",
    "video/mp4",
}
DANGEROUS_KEYS = {"api_key_cmd", "api_key_file", "secret_ref"}
CONFIG_KEYS = {"mode", "language", "provider_type", "gateway_id", "base_url", "model", "api_key"}
MASKED = {"[redacted]", "••••••••", "********", "************", "[已配置]", "已托管加密"}


def _walk_forbidden(value: Any) -> bool:
    if isinstance(value, dict):
        return any(k in DANGEROUS_KEYS or k not in CONFIG_KEYS for k in value) or any(
            _walk_forbidden(v) for v in value.values()
        )
    if isinstance(value, list):
        return any(_walk_forbidden(v) for v in value)
    return False


def _mime_magic(mime: str, data: bytes) -> bool:
    if mime in ("audio/webm", "video/webm"):
        return data.startswith(bytes.fromhex("1a45dfa3"))
    if mime == "audio/ogg":
        return data.startswith(b"OggS")
    if mime in ("audio/wav", "audio/x-wav"):
        return len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WAVE"
    if mime in ("audio/mpeg", "audio/mp3"):
        return data.startswith(b"ID3") or (len(data) >= 2 and data[0] == 0xFF and data[1] in (0xFB, 0xF3, 0xF2, 0xFA))
    if mime in ("audio/mp4", "video/mp4"):
        return len(data) >= 8 and data[4:8] == b"ftyp"
    if mime == "audio/flac":
        return data.startswith(b"fLaC")
    return False


async def _bounded_read(stream: Any, limit: int) -> bytes:
    chunks = []
    size = 0
    while True:
        chunk = await stream.read(min(16384, limit + 1 - size))
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > limit:
            raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=size)
        chunks.append(chunk)


class _LimitedStream:
    """Count wire bytes, including multipart headers/epilogue, even without length."""

    def __init__(self, stream: Any, limit: int) -> None:
        self.stream, self.limit, self.size = stream, limit, 0

    def _count(self, data: bytes) -> bytes:
        self.size += len(data)
        if self.size > self.limit:
            raise web.HTTPRequestEntityTooLarge(max_size=self.limit, actual_size=self.size)
        return data

    async def read(self, n: int = -1) -> bytes:
        return self._count(await self.stream.read(min(n if n >= 0 else 16384, self.limit + 1 - self.size)))

    async def readline(self, **kwargs: Any) -> bytes:
        # StreamReader has a finite internal line limit; the wire cap is also enforced.
        return self._count(await self.stream.readline(**kwargs))

    def unread_data(self, data: bytes) -> None:
        self.size -= len(data)
        self.stream.unread_data(data)

    def at_eof(self) -> bool:
        return self.stream.at_eof()


class STTService:
    def __init__(
        self,
        auth_mgr: Any,
        secrets_config: Any,
        audit: Any,
        gateway_service: Any = None,
        *,
        config_path: Path | None = None,
    ) -> None:
        self.auth_mgr, self.secrets_config, self.audit, self.gateway_service = (
            auth_mgr,
            secrets_config,
            audit,
            gateway_service,
        )
        self.config_path = Path(config_path or (Path.home() / ".config/agy-tg-bridge/studio_stt.json"))
        self._semaphore = asyncio.Semaphore(MAX_CONCURRENT_TRANSCRIBES)
        self._closed = False
        self._config_lock = asyncio.Lock()

    def _read_config(self) -> dict[str, Any]:
        return _read_regular_json_no_symlink(self.config_path, max_bytes=MAX_CONFIG_BYTES) or {}

    def _public_config(self, config: dict[str, Any]) -> dict[str, Any]:
        ref = config.get("secret_ref")
        has_key = isinstance(ref, dict) and bool(ref)
        return {
            "mode": config.get("mode", "auto"),
            "language": config.get("language", "auto"),
            "provider_type": config.get("provider_type", "custom"),
            "gateway_id": config.get("gateway_id", ""),
            "base_url": config.get("base_url", ""),
            "model": config.get("model", "whisper-1"),
            "has_api_key": has_key,
            "api_key_masked": "••••••••" if has_key else "",
            "secret_backend_ready": self.secrets_config.secret_store.openbao.is_available(),
            "limits": {
                "max_audio_bytes": MAX_AUDIO_BYTES,
                "max_multipart_bytes": MAX_MULTIPART_BYTES,
                "max_concurrent": MAX_CONCURRENT_TRANSCRIBES,
                "max_response_bytes": MAX_RESPONSE_BYTES,
            },
        }

    async def _gate(self, request: web.Request, *, media: str) -> tuple[dict[str, Any] | None, web.Response | None]:
        sess, denial = await self._check_gate(request, media=media)
        if denial is not None:
            self.audit.record(
                action="stt.request",
                status_code=denial.status,
                outcome="denied",
                client_ip=self.auth_mgr.extract_client_ip(request),
                target_id="stt",
                sess=sess,
            )
        return sess, denial

    async def _check_gate(
        self, request: web.Request, *, media: str
    ) -> tuple[dict[str, Any] | None, web.Response | None]:
        ok, err = self.auth_mgr.check_same_origin(request, require_origin=True)
        site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if not ok or (site and site not in ("same-origin", "none")):
            return None, web.json_response({"error": "origin rejected"}, status=403)
        content_type = request.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != media:
            return None, web.json_response({"error": "unsupported content type"}, status=415)
        ok, sess, error, status = await self.auth_mgr.authenticate_request(request)
        if not ok or not sess:
            return None, web.json_response({"error": error or "unauthorized"}, status=status)
        if sess.get("must_change_password"):
            return None, web.json_response({"error": "password change required"}, status=403)
        ok, error = self.auth_mgr.check_csrf(request, sess)
        if not ok or sess.get("role") != "admin":
            return None, web.json_response({"error": error or "admin required"}, status=403)
        return sess, None

    async def handle_get_config(self, request: web.Request) -> web.Response:
        ok, sess, error, status = await self.auth_mgr.authenticate_request(request)
        if not ok or not sess:
            return web.json_response({"error": error or "unauthorized"}, status=status)
        return web.json_response(self._public_config(self._read_config()), headers={"Cache-Control": "no-store"})

    def _validate_config(self, body: dict[str, Any], old: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body, dict) or _walk_forbidden(body) or set(body) - CONFIG_KEYS:
            raise ValueError("unsupported configuration field")
        if any(not isinstance(v, str) for v in body.values()):
            raise ValueError("configuration values must be strings")
        mode, language = body.get("mode", old.get("mode", "auto")), body.get("language", old.get("language", "auto"))
        provider = body.get("provider_type", old.get("provider_type", "custom"))
        if (
            mode not in ("auto", "browser", "server")
            or not re.fullmatch(r"auto|[a-z]{2,3}(?:-[A-Za-z]{2,8})?", language)
            or provider not in ("gateway", "custom")
        ):
            raise ValueError("invalid STT option")
        result = {
            "mode": mode,
            "language": language,
            "provider_type": provider,
            "gateway_id": str(body.get("gateway_id", old.get("gateway_id", "")))[:128],
            "base_url": str(body.get("base_url", old.get("base_url", "")))[:2048],
            "model": str(body.get("model", old.get("model", "whisper-1")))[:128],
        }
        if provider == "custom" and result["base_url"]:
            valid, normalized, _ = validate_gateway_base_url(result["base_url"])
            if not valid:
                raise ValueError("invalid base URL")
            result["base_url"] = normalized
        old_origin = _normalized_url_origin(old.get("base_url"))
        new_origin = _normalized_url_origin(result["base_url"])
        same_origin = old_origin is not None and old_origin == new_origin
        ref = (
            old.get("secret_ref")
            if old.get("provider_type", "custom") == "custom" and provider == "custom" and same_origin
            else None
        )
        key = body.get("api_key")
        if (
            isinstance(key, str)
            and key.strip()
            and key.strip().lower() not in MASKED
            and not any(c in key for c in "•●*…")
        ):
            if provider == "gateway":
                raise ValueError("API key is only supported for custom providers")
            if len(key) > 4096 or any(ord(c) < 32 for c in key):
                raise ValueError("invalid API key")
            store = self.secrets_config.secret_store
            bao = store.openbao
            if not bao.is_available():
                raise RuntimeError("secret backend unavailable")
            result["secret_ref"] = ("pending", key.strip())
        elif ref:
            result["secret_ref"] = ref
        return result

    async def handle_put_config(self, request: web.Request) -> web.Response:
        async with self._config_lock:
            return await self._handle_put_config(request)

    async def _handle_put_config(self, request: web.Request) -> web.Response:
        sess, denial = await self._gate(request, media="application/json")
        if denial is not None:
            return denial
        try:
            raw = await _bounded_read(request.content, MAX_CONFIG_BYTES)
            if len(raw) > MAX_CONFIG_BYTES:
                return web.json_response({"error": "configuration too large"}, status=413)
            body = json.loads(raw)
            old = self._read_config()
            config = self._validate_config(body, old)
            pending = config.pop("secret_ref", None)
            if pending and isinstance(pending, tuple):
                config["secret_ref"] = await self.secrets_config.secret_store.openbao.put_secret(
                    "studio-stt-" + uuid.uuid4().hex, pending[1]
                )
            elif pending:
                config["secret_ref"] = pending
            _write_json_0600_atomic(self.config_path, config)
            self.audit.record(
                action="stt.config.update",
                status_code=200,
                outcome="ok",
                client_ip=self.auth_mgr.extract_client_ip(request),
                target_id="stt",
                sess=sess,
            )
            return web.json_response(self._public_config(config))
        except web.HTTPException:
            raise
        except RuntimeError:
            return web.json_response({"error": "secret backend unavailable"}, status=503)
        except (ValueError, json.JSONDecodeError):
            return web.json_response({"error": "invalid STT configuration"}, status=400)
        except Exception as exc:
            log.warning("STT config write failed: %s", type(exc).__name__)
            return web.json_response({"error": "configuration unavailable"}, status=503)

    async def _read_audio(self, request: web.Request) -> tuple[bytes, str] | web.Response:
        length = request.content_length
        if length is not None and length > MAX_MULTIPART_BYTES:
            return web.json_response({"error": "multipart too large"}, status=413)
        stream = _LimitedStream(request.content, MAX_MULTIPART_BYTES)
        reader = aiohttp.MultipartReader(request.headers, stream)
        found: tuple[bytes, str] | None = None
        total = 0
        while part := await reader.next():
            if not isinstance(part, aiohttp.BodyPartReader):
                raise ValueError("nested multipart rejected")
            chunks: list[bytes] = []
            part_size = 0
            while True:
                chunk = await part.read_chunk(CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                part_size += len(chunk)
                if total > MAX_MULTIPART_BYTES or part_size > MAX_AUDIO_BYTES:
                    return web.json_response({"error": "audio too large"}, status=413)
                chunks.append(chunk)
            if part.filename:
                if found is not None:
                    return web.json_response({"error": "multiple audio files"}, status=400)
                if not part_size:
                    return web.json_response({"error": "empty audio"}, status=400)
                mime = part.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if mime not in ALLOWED_MIME:
                    return web.json_response({"error": "unsupported audio type"}, status=415)
                audio = b"".join(chunks)
                if not _mime_magic(mime, audio):
                    return web.json_response({"error": "audio signature mismatch"}, status=415)
                found = (audio, mime)
        while await stream.read(CHUNK_BYTES):
            pass
        return found or web.json_response({"error": "audio file required"}, status=400)

    async def _checked_target(self, base_url: str) -> tuple[str, list[dict[str, Any]]]:
        ok, norm, error = validate_gateway_base_url(base_url)
        if not ok:
            raise ValueError(error)
        parsed = urlsplit(norm)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host in ("localhost", "::1", "127.0.0.1"):
            return norm, [
                {
                    "hostname": host,
                    "host": host if host != "localhost" else "127.0.0.1",
                    "port": port,
                    "family": socket.AF_INET6 if host == "::1" else socket.AF_INET,
                    "proto": socket.IPPROTO_TCP,
                    "flags": socket.AI_NUMERICHOST | socket.AI_NUMERICSERV,
                }
            ]
        ok_dns, _, records_dns = await self.gateway_service._dns_check_for_probe(norm)
        if not ok_dns:
            raise ValueError("DNS answer rejected")
        ips = [ipaddress.ip_address(record["host"]) for record in records_dns]
        if not ips:
            raise ValueError("DNS failure")
        records = []
        for ip in ips:
            if ip.version == 6 and ip.ipv4_mapped:
                raise ValueError("mapped address rejected")
            blocked, _ = _is_blocked_ip(ip)
            if blocked or not ip.is_global:
                raise ValueError("private DNS answer rejected")
            records.append(
                {
                    "hostname": host,
                    "host": ip.compressed,
                    "port": port,
                    "family": socket.AF_INET6 if ip.version == 6 else socket.AF_INET,
                    "proto": socket.IPPROTO_TCP,
                    "flags": socket.AI_NUMERICHOST | socket.AI_NUMERICSERV,
                }
            )
        return norm, records

    async def _transcribe(self, config: dict[str, Any], audio: bytes, mime: str) -> dict[str, Any]:
        if config.get("provider_type") == "gateway":
            entries = self.gateway_service._read_raw_entries() if self.gateway_service else []
            gateway = next((e for e in entries if e.get("id") == config.get("gateway_id")), None)
            if not gateway or gateway.get("read_only_cmd") or gateway.get("api_key_cmd"):
                raise ValueError("gateway unavailable")
            base_url = gateway.get("base_url", "")
            ref = gateway.get("secret_ref")
        else:
            base_url, ref = config.get("base_url", ""), config.get("secret_ref")
        norm, records = await self._checked_target(base_url)
        key = ""
        if isinstance(ref, dict):
            if config.get("provider_type") == "gateway":
                key = await self.secrets_config.secret_store.resolve_gateway_secret(ref)
            elif ref.get("backend") == "openbao":
                key = await self.secrets_config.secret_store.openbao.get_secret(ref) or ""
            else:
                raise ValueError("unsupported secret backend")
        elif config.get("provider_type") == "gateway":
            env_name = gateway.get("api_key_env", "")
            if isinstance(env_name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_name):
                key = os.environ.get(env_name, "")
            else:
                key = str(gateway.get("api_key") or "")
        host, port = urlsplit(norm).hostname or "", urlsplit(norm).port or (443 if norm.startswith("https:") else 80)
        connector = aiohttp.TCPConnector(resolver=_PinnedResolver(host, port, records), use_dns_cache=False)
        timeout = aiohttp.ClientTimeout(total=TOTAL_TIMEOUT_SEC, connect=CONNECT_TIMEOUT_SEC)
        endpoint = norm.rstrip("/") + "/audio/transcriptions"
        form = aiohttp.FormData()
        form.add_field("file", audio, filename="audio", content_type=mime)
        form.add_field("model", config.get("model", "whisper-1"))
        form.add_field("language", config.get("language", "auto"))
        headers = {"Authorization": "Bearer " + key} if key else {}
        try:
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as cli:
                async with cli.post(endpoint, data=form, headers=headers, allow_redirects=False) as response:
                    raw = await _bounded_read(response.content, MAX_RESPONSE_BYTES)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise ValueError("upstream response too large")
                    if response.status >= 300:
                        raise ValueError("upstream rejected transcription")
                    payload = json.loads(raw.decode("utf-8"))
                    if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
                        raise ValueError("invalid upstream transcription")
                    text = str(payload.get("text", ""))[:20000]
                    if key:
                        text = text.replace(key, "[REDACTED]")
                    return {"text": redact_secrets_only(text, max_len=20000)}
        except Exception as exc:
            log.warning("STT upstream failed: %s", redact_secrets_only(type(exc).__name__, max_len=512))
            raise RuntimeError("transcription upstream failed") from None

    async def handle_transcribe(self, request: web.Request) -> web.Response:
        sess, denial = await self._gate(request, media="multipart/form-data")
        if denial is not None:
            return denial
        try:
            audio_result = await self._read_audio(request)
            if isinstance(audio_result, web.Response):
                return audio_result
            audio, mime = audio_result
            try:
                await asyncio.wait_for(self._semaphore.acquire(), QUEUE_WAIT_TIMEOUT_SEC)
            except TimeoutError:
                return web.json_response({"error": "transcription queue full"}, status=429)
            try:
                _, revoked = await self._gate(request, media="multipart/form-data")
                if revoked is not None:
                    return revoked
                result = await self._transcribe(self._read_config(), audio, mime)
                _, revoked = await self._gate(request, media="multipart/form-data")
                if revoked is not None:
                    return revoked
                return web.json_response(result)
            finally:
                self._semaphore.release()
        except (ValueError, AssertionError, aiohttp.ClientPayloadError):
            return web.json_response({"error": "invalid multipart or upstream response"}, status=400)
        except (RuntimeError, OSError, TimeoutError):
            return web.json_response({"error": "transcription unavailable"}, status=502)

    async def close_all(self) -> None:
        self._closed = True
        # aiohttp clients are request-scoped; semaphore has no external resources.
        await asyncio.sleep(0)
