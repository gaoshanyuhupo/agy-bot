#!/usr/bin/env python3
"""Discover canary models using the same CLI, environment and cwd as a real probe.

No host configuration, provider environment, or credentials are inferred or changed.
A failed or unparseable listing is an error, never a reason to skip a security probe.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import subprocess
from typing import Mapping, Sequence

CANARY_MODEL_PRIORITY = ("gemini-4-hydrogen-low", "gemini-4-carbon-low")
MODEL_DISCOVERY_TIMEOUT = 15.0
_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\-]*\Z")
_HEADERS = frozenset({"id", "model", "model id", "model_id", "slug"})
_DIAGNOSTIC_WORDS = frozenset({
    "error", "warning", "failed", "fatal", "unauthorized", "usage", "authentication",
    "login", "network", "please", "not",
})


class ModelDiscoveryError(RuntimeError):
    """An explicit failure to list or select a usable CLI model."""


@dataclass(frozen=True)
class ModelSelection:
    model: str
    available_models: tuple[str, ...]
    source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "model": self.model,
            "available_models": list(self.available_models),
            "selection_source": self.source,
        }


def _checked_model_id(value: object) -> str:
    if not isinstance(value, str) or not _MODEL_ID.fullmatch(value.strip()):
        raise ModelDiscoveryError("Invalid model identifier in agy models output")
    model_id = value.strip()
    if model_id.lower().rstrip(":") in _DIAGNOSTIC_WORDS:
        raise ModelDiscoveryError("Diagnostic text is not a model identifier")
    return model_id


def parse_agy_model_inventory(output: str) -> tuple[dict[str, object], ...]:
    """Shared inventory parser for CLI discovery and account-bound display.

    Only explicit native/static/alias provenance is retained. A listed identifier
    is never an entitlement decision; aliases are entries, not extra quota pools.
    Unknown JSON schemas, malformed rows and empty listings are failures.
    """
    if not isinstance(output, str):
        raise ModelDiscoveryError("agy models output must be text")
    text = _ANSI_ESCAPE.sub("", output).strip()
    if not text:
        raise ModelDiscoveryError("agy models returned an empty model inventory")
    entries: dict[str, dict[str, object]] = {}

    def add(value: object, metadata: dict | None = None) -> None:
        model_id = _checked_model_id(value)
        meta = metadata or {}
        provenance = meta.get("provenance", "native")
        if not isinstance(provenance, str) or provenance not in {"native", "static", "alias"}:
            raise ModelDiscoveryError("Invalid model provenance in agy models output")
        alias_of = meta.get("alias_of")
        if alias_of is not None:
            alias_of = _checked_model_id(alias_of)
            provenance = "alias"
        if provenance == "alias" and not alias_of:
            raise ModelDiscoveryError("Model alias is missing its target")
        label = meta.get("label", meta.get("name", model_id))
        if not isinstance(label, str):
            raise ModelDiscoveryError("Invalid model label in agy models output")
        entry: dict[str, object] = {
            "id": model_id,
            "label": re.sub(r"[\x00-\x1f\x7f]", "", label).strip()[:160] or model_id,
            "provenance": provenance,
            "entitlement": "unknown",
        }
        if alias_of:
            entry["alias_of"] = alias_of
        for key in ("selectable", "disabled"):
            if key in meta:
                if not isinstance(meta[key], bool):
                    raise ModelDiscoveryError(f"Invalid model {key} in agy models output")
                entry[key] = meta[key]
        entries.setdefault(model_id, entry)

    if text.startswith(("[", "{")):
        try:
            data = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise ModelDiscoveryError("Invalid JSON from agy models") from exc
        if isinstance(data, dict):
            data = data.get("models")
        if not isinstance(data, list):
            raise ModelDiscoveryError("agy models JSON must be a model list or an object with a models list")
        for item in data:
            add(item.get("id") if isinstance(item, dict) else item, item if isinstance(item, dict) else None)
    else:
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.lower().rstrip(":") == "available models":
                continue
            if re.fullmatch(r"[-=+|\s]+", line):
                continue
            columns = re.split(r"\s{2,}|\t+", line, maxsplit=1)
            first = columns[0].strip()
            if len(columns) == 2 and first.lower() in _HEADERS:
                continue
            if len(columns) == 1 and not re.search(r"[-._:/@+0-9]", first):
                raise ModelDiscoveryError(f"Unrecognized agy models row {line_number} (expected model ID/name columns)")
            try:
                add(first, {"label": columns[1].strip() if len(columns) == 2 else first})
            except ModelDiscoveryError as exc:
                raise ModelDiscoveryError(f"Unrecognized agy models row {line_number} (expected model ID/name columns)") from exc
    if not entries:
        raise ModelDiscoveryError("agy models returned no usable model identifiers")
    return tuple(entries.values())


def parse_agy_models(output: str) -> tuple[str, ...]:
    """Parse ANSI-safe ID/name, JSON or bare slugs using the shared inventory contract."""
    return tuple(str(entry["id"]) for entry in parse_agy_model_inventory(output))



def discover_agy_models(
    agy_bin: str,
    *,
    env: Mapping[str, str],
    cwd: str | Path,
    timeout: float = MODEL_DISCOVERY_TIMEOUT,
) -> tuple[str, ...]:
    """Run exactly ``[agy_bin, 'models']`` with the caller's invocation context."""
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ModelDiscoveryError(f"Model discovery timeout must be positive and finite, got {timeout!r}")
    cmd = [str(agy_bin), "models"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=dict(env),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ModelDiscoveryError(f"agy models discovery timed out after {timeout:g}s ({agy_bin})") from exc
    except (OSError, UnicodeError) as exc:
        raise ModelDiscoveryError(f"agy models discovery could not execute {agy_bin}: {type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        # CLI/provider diagnostics can contain credentials or an authenticated URL.
        # Report the exact failed phase/rc without copying untrusted process output.
        raise ModelDiscoveryError(
            f"agy models discovery failed with rc={proc.returncode} ({agy_bin}); "
            "check effective CLI authentication/provider connectivity"
        )
    try:
        return parse_agy_models(proc.stdout)
    except ModelDiscoveryError as exc:
        raise ModelDiscoveryError(f"agy models discovery parse failed ({agy_bin}): {exc}") from exc


def select_canary_model(
    available_models: Sequence[str],
    *,
    preferred_models: Sequence[str] = CANARY_MODEL_PRIORITY,
    override: str | None = None,
) -> ModelSelection:
    """Prefer hydrogen-low, then carbon-low, otherwise the first real inventory ID.

    An explicit override is intentional: it must be in the inventory and is never
    silently replaced by a fallback. No inherited model setting is used as one.
    """
    models = tuple(dict.fromkeys(_checked_model_id(model) for model in available_models))
    if not models:
        raise ModelDiscoveryError("Cannot select a canary model from an empty inventory")
    if override is not None:
        selected = _checked_model_id(override)
        if selected not in models:
            raise ModelDiscoveryError(f"Explicit canary model {selected!r} is not available in agy models inventory")
        return ModelSelection(selected, models, "explicit")
    for preferred in preferred_models:
        if preferred in models:
            return ModelSelection(preferred, models, "priority")
    return ModelSelection(models[0], models, "first-available")


def discover_canary_model(
    agy_bin: str,
    *,
    env: Mapping[str, str],
    cwd: str | Path,
    timeout: float = MODEL_DISCOVERY_TIMEOUT,
    preferred_models: Sequence[str] = CANARY_MODEL_PRIORITY,
    override: str | None = None,
) -> ModelSelection:
    return select_canary_model(
        discover_agy_models(agy_bin, env=env, cwd=cwd, timeout=timeout),
        preferred_models=preferred_models,
        override=override,
    )
