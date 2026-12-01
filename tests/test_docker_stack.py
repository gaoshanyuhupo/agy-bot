#!/usr/bin/env python3
"""Offline security & contract tests for Wave 2 Docker full stack (`Dockerfile`, `.dockerignore`,
`docker-compose.example.yml`, `pyproject.toml`, `bridge/.env.example`, `docs/AI-INSTALL.md`).
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
import unittest
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]


def _dockerignore_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a Docker `.dockerignore` glob pattern (including `**`) to a compiled regex."""
    pat = pattern.strip().lstrip("/")
    is_dir = pat.endswith("/")
    pat = pat.rstrip("/")
    out: List[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "*" and i + 1 < n and pat[i + 1] == "*":
            if i + 2 < n and pat[i + 2] == "/":
                out.append("(?:.*/)?")
                i += 3
            else:
                out.append(".*")
                i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    if is_dir:
        out.append("(?:/.*)?$")
    else:
        out.append("(?:/.*)?$")
    return re.compile("".join(out))


def _load_dockerignore_rules(path: Path) -> List[Tuple[bool, re.Pattern[str]]]:
    rules: List[Tuple[bool, re.Pattern[str]]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        body = line[1:].strip() if negated else line
        if not body:
            continue
        rules.append((negated, _dockerignore_pattern_to_regex(body)))
    return rules


def _is_dockerignored(rel_path: str, rules: List[Tuple[bool, re.Pattern[str]]]) -> bool:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    ignored = False
    for negated, regex in rules:
        if regex.match(norm):
            ignored = not negated
    return ignored


class TestDockerfileAndPyproject(unittest.TestCase):
    """C1: Two-stage non-root Dockerfile & pyproject.toml `studio` extra contract."""

    def test_pyproject_defines_studio_channels_feishu_extras(self):
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        opt = data["project"]["optional-dependencies"]
        self.assertIn("studio", opt)
        self.assertTrue(any("aiohttp>=3.9,<4.0" in dep for dep in opt["studio"]))
        self.assertIn("channels", opt)
        self.assertTrue(any("aiohttp" in dep for dep in opt["channels"]))
        self.assertIn("feishu", opt)
        self.assertTrue(any("lark-oapi" in dep for dep in opt["feishu"]))

    def test_dockerfile_strict_two_stage_whitelist_and_non_root(self):
        raw = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]

        from_lines = [ln for ln in lines if ln.upper().startswith("FROM ")]
        self.assertEqual(2, len(from_lines), f"Expected strictly 2 FROM stages, got: {from_lines}")
        self.assertIn("node:22-slim", from_lines[0])
        self.assertIn("python:3.12-slim", from_lines[1])

        # Stage 1 order: package*.json COPY -> npm ci -> webui/ COPY -> npm run build
        idx_pkg = raw.index("COPY webui/package.json webui/package-lock.json")
        idx_ci = raw.index("npm ci")
        idx_src = raw.index("COPY webui/ ")
        idx_build = raw.index("npm run build")
        self.assertLess(idx_pkg, idx_ci)
        self.assertLess(idx_ci, idx_src)
        self.assertLess(idx_src, idx_build)

        # Stage 2 strict whitelist COPY — NO broad `COPY . .`
        copy_lines = [ln for ln in lines if ln.upper().startswith("COPY ")]
        for cln in copy_lines:
            self.assertNotRegex(cln, r"^COPY\s+\.\s+\.", f"Broad COPY forbidden: {cln}")
            for forbidden in ("host-private", ".git", "systemd", ".env", "node_modules"):
                self.assertNotIn(forbidden, cln, f"Forbidden path in COPY: {cln}")

        # Required Stage 2 whitelisted targets + dist from builder
        required_copies = (
            "pyproject.toml",
            "README.md",
            "bridge/",
            "browser_hub/",
            "studio/",
            "scripts/security_audit.py",
            "config/",
            "hooks/",
            "--from=webui-builder",
            "/webui/dist",
        )
        copy_blob = "\n".join(copy_lines)
        for req in required_copies:
            self.assertIn(req, copy_blob, f"Missing whitelisted COPY item: {req}")

        # Build args: INSTALL_CHANNELS_EXTRA=0 only; no secret ARGs; no sudo
        arg_lines = [ln for ln in lines if ln.upper().startswith("ARG ")]
        self.assertEqual(["ARG INSTALL_CHANNELS_EXTRA=0"], arg_lines)
        self.assertNotRegex(raw.lower(), r"\bapt-get\s+install[^\n]*\bsudo\b")
        self.assertIn(".[studio]", raw)
        self.assertIn(".[studio,channels,feishu]", raw)

        # Non-root user agy (UID/GID 1000) as final USER + zero-secret HEALTHCHECK
        self.assertIn("--gid 1000 agy", raw)
        self.assertIn("--uid 1000", raw)
        user_lines = [ln for ln in lines if ln.upper().startswith("USER ")]
        self.assertTrue(user_lines, "Dockerfile must specify USER")
        self.assertEqual("USER agy", user_lines[-1])
        self.assertTrue(any(ln.upper().startswith("HEALTHCHECK ") for ln in lines))


class TestDockerignoreEscapeDefense(unittest.TestCase):
    """C2: `.dockerignore` blocks 20+ sensitive/private/cache paths while allowing sanitized examples."""

    def test_dockerignore_blocks_sensitive_paths_and_allows_build_inputs(self):
        rules = _load_dockerignore_rules(REPO_ROOT / ".dockerignore")

        must_ignore = [
            ".git/config",
            ".git/HEAD",
            ".env",
            ".env.coordinator",
            ".env.worker",
            "sub/.env.prod",
            "local.env",
            "nested/local.env",
            "a.token",
            "dir/secret.token",
            "k.pem",
            "k.key",
            "fed_bots.json",
            "state/fed_bots.json",
            ".bao_credentials.json",
            "auth.json",
            "credentials.json",
            "profiles.json",
            "state/runtime.json",
            "backups/2026.tar.gz",
            "webui/node_modules/react/index.js",
            "webui/dist/index.html",
            ".gemini/oauth_creds.json",
            "host-private/egress-node-pool/SKILL.md",
            "systemd/agy-tg-bridge.service",
            "bin/bao",
            ".agents/skills/google-profile/SKILL.md",
            ".agents/skills/openbao/SKILL.md",
            ".pytest_cache/README.md",
            "data.sqlite",
            "nested/data.sqlite3",
            "runtime.sock",
            "audit.jsonl",
            ".worktrees/feature/test.py",
        ]
        for rel in must_ignore:
            self.assertTrue(
                _is_dockerignored(rel, rules),
                f"Expected .dockerignore to block sensitive/excluded path: {rel}",
            )

        must_allow = [
            "bridge/.env.example",
            ".env.example",
            "webui/package.json",
            "webui/package-lock.json",
            "webui/src/App.tsx",
            "pyproject.toml",
            "README.md",
            "bridge/bridge.py",
            "studio/server.py",
            "browser_hub/__init__.py",
            "scripts/security_audit.py",
            "hooks/hooks.json",
            "config/mcp_config.example.json",
        ]
        for rel in must_allow:
            self.assertFalse(
                _is_dockerignored(rel, rules),
                f"Expected .dockerignore NOT to block required build input: {rel}",
            )


class TestDockerComposeExample(unittest.TestCase):
    """C3: `docker-compose.example.yml` loopback locking, least-privilege, required:false env_file, 4 profiles."""

    COMPOSE_PATH = REPO_ROOT / "docker-compose.example.yml"

    def _run_compose_config(self, profiles: Tuple[str, ...] = ()) -> dict:
        cmd = ["docker", "compose", "-f", str(self.COMPOSE_PATH)]
        for prof in profiles:
            cmd.extend(["--profile", prof])
        cmd.extend(["config", "--format", "json"])
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)
        self.assertEqual(0, proc.returncode, f"docker compose config failed: {proc.stderr}")
        return json.loads(proc.stdout)

    def test_compose_static_security_invariants(self):
        raw = self.COMPOSE_PATH.read_text(encoding="utf-8")

        # No wildcard/unbound host port specs
        self.assertNotIn("0.0.0.0:", raw)
        self.assertNotIn("[::]:", raw)
        self.assertNotRegex(raw, r'^\s*-\s*"?\d{2,5}:\d{2,5}"?\s*$', "Bare host port without 127.0.0.1 is forbidden")

        # No forbidden host escapes or root overrides
        self.assertNotRegex(raw, r"(?m)^\s*privileged\s*:\s*true\b")
        self.assertNotRegex(raw, r"(?m)^\s*(network_mode|pid|ipc)\s*:\s*[\"']?host[\"']?\b")
        self.assertNotRegex(raw, r"(?m)^\s*user\s*:\s*[\"']?(root|0(?::0)?)[\"']?\b")
        for bad_mount in ("/var/run/docker.sock", "/run/docker.sock", ":/etc", ":/root", "- /:/"):
            self.assertNotIn(bad_mount, raw, f"Forbidden host mount found: {bad_mount}")

        # All env_file items must declare required: false
        raw_lines = raw.splitlines()
        env_file_blocks: List[str] = []
        i = 0
        while i < len(raw_lines):
            if raw_lines[i].strip() == "env_file:":
                base_indent = len(raw_lines[i]) - len(raw_lines[i].lstrip())
                blk_lines: List[str] = []
                i += 1
                while i < len(raw_lines):
                    cur = raw_lines[i]
                    if cur.strip() and (len(cur) - len(cur.lstrip())) <= base_indent:
                        break
                    blk_lines.append(cur)
                    i += 1
                env_file_blocks.append("\n".join(blk_lines))
            else:
                i += 1
        self.assertGreaterEqual(len(env_file_blocks), 6)
        for blk in env_file_blocks:
            self.assertIn("required: false", blk, f"env_file block missing required: false:\n{blk}")

    def test_compose_cli_topology_and_hardening_all_profiles(self):
        if not shutil.which("docker"):
            self.skipTest("docker CLI not installed in test environment")

        # Default stack (no profile) -> strictly agy-coordinator + agy-studio
        default_cfg = self._run_compose_config()
        self.assertEqual(
            {"agy-coordinator", "agy-studio"},
            set(default_cfg["services"].keys()),
        )

        # Full 4 profiles -> all 6 services
        full_cfg = self._run_compose_config(profiles=("team", "pi", "federation", "channels"))
        services = full_cfg["services"]
        self.assertEqual(
            {
                "agy-coordinator",
                "agy-studio",
                "agy-worker",
                "agy-pi-worker",
                "agy-federation-hub",
                "agy-channels",
            },
            set(services.keys()),
        )

        # Every service must satisfy container least-privilege invariants
        bot_state_files: List[str] = []
        for sname, svc in services.items():
            self.assertIn("no-new-privileges:true", svc.get("security_opt") or [], f"{sname} missing no-new-privileges")
            self.assertIn("ALL", svc.get("cap_drop") or [], f"{sname} missing cap_drop: ALL")
            self.assertTrue(svc.get("read_only") is True, f"{sname} must set read_only: true")
            tmpfs_list = svc.get("tmpfs") or []
            self.assertTrue(
                any(str(t).startswith("/tmp") for t in tmpfs_list),
                f"{sname} must mount tmpfs /tmp",
            )
            self.assertNotEqual(True, svc.get("privileged"), f"{sname} must not be privileged")
            self.assertNotEqual("host", svc.get("network_mode"), f"{sname} must not use host network")
            self.assertNotEqual("host", svc.get("pid"), f"{sname} must not use host pid")
            self.assertNotEqual("host", svc.get("ipc"), f"{sname} must not use host ipc")
            self.assertNotIn(str(svc.get("user") or "").lower(), ("root", "0", "0:0"), f"{sname} must not run as root")

            # Every exposed port must bind strictly to 127.0.0.1
            for port_entry in svc.get("ports") or []:
                self.assertEqual(
                    "127.0.0.1",
                    port_entry.get("host_ip"),
                    f"{sname} exposed port not locked to 127.0.0.1: {port_entry}",
                )

            # Shared agy-bot-bus volume mounted on every service
            vols = svc.get("volumes") or []
            self.assertTrue(
                any(v.get("source") == "agy-bot-bus" for v in vols if isinstance(v, dict)),
                f"{sname} must mount agy-bot-bus",
            )
            for v in vols:
                if isinstance(v, dict):
                    src = str(v.get("source") or "")
                    self.assertNotIn("docker.sock", src)
                    self.assertNotIn(src, ("/", "/etc", "/root"))

            env_map = svc.get("environment") or {}
            if "AGY_TG_STATE_FILE" in env_map:
                bot_state_files.append(str(env_map["AGY_TG_STATE_FILE"]))

        # Independent AGY_TG_STATE_FILE across all 3 bridge bot services
        self.assertEqual(3, len(bot_state_files))
        self.assertEqual(len(bot_state_files), len(set(bot_state_files)), "Bot state files must be distinct")

        # Studio healthcheck /healthz & loopback port 18796
        studio = services["agy-studio"]
        studio_hc = " ".join(studio.get("healthcheck", {}).get("test") or [])
        self.assertIn("/healthz", studio_hc)
        self.assertTrue(any(p.get("target") == 18796 and p.get("host_ip") == "127.0.0.1" for p in studio.get("ports") or []))

        # Federation Hub non-loopback container opt-in + /hub/v1/health + loopback port 18799
        fed = services["agy-federation-hub"]
        self.assertEqual("1", str(fed.get("environment", {}).get("AGY_FEDERATION_HUB_ALLOW_NON_LOOPBACK")))
        fed_hc = " ".join(fed.get("healthcheck", {}).get("test") or [])
        self.assertIn("/hub/v1/health", fed_hc)
        self.assertTrue(any(p.get("target") == 18799 and p.get("host_ip") == "127.0.0.1" for p in fed.get("ports") or []))

        # Pi worker profile sets AGY_AGENT_DRIVER=pi
        pi_svc = services["agy-pi-worker"]
        self.assertEqual("pi", pi_svc.get("environment", {}).get("AGY_AGENT_DRIVER"))


class TestEnvExampleDocsAndTruthRegistries(unittest.TestCase):
    """C6 & C7: `.env.example`, `docs/AI-INSTALL.md`, and truth-source registration parity."""

    def test_env_example_has_driver_google_policy_and_9_channels(self):
        env_txt = (REPO_ROOT / "bridge/.env.example").read_text(encoding="utf-8")
        self.assertIn("AGY_AGENT_DRIVER=agy", env_txt)
        self.assertIn("PI_MODEL=", env_txt)
        self.assertIn("BROWSER_HUB_GOOGLE_POLICY=dedicated_only", env_txt)
        self.assertNotIn("BROWSER_HUB_GOOGLE_POLICY=all_open", env_txt)
        for key in (
            "AGY_TG_BOT_TOKEN",
            "AGY_CHANNEL_WEBHOOK_SECRET",
            "AGY_CHANNEL_DISCORD_BOT_TOKEN",
            "AGY_CHANNEL_SLACK_APP_TOKEN",
            "AGY_CHANNEL_DINGTALK_CLIENT_ID",
            "AGY_CHANNEL_WECOM_BOT_ID",
            "AGY_CHANNEL_WEIXIN_BOT_TOKEN",
            "AGY_CHANNEL_FEISHU_APP_ID",
            "AGY_CHANNEL_EMAIL_IMAP_HOST",
            "AGY_CHANNEL_MANAGER_CONFIG",
        ):
            self.assertIn(key, env_txt, f"Missing channel key in bridge/.env.example: {key}")

    def test_ai_install_docs_alignment(self):
        doc = (REPO_ROOT / "docs/AI-INSTALL.md").read_text(encoding="utf-8")
        for expected in (
            "node:22-slim",
            "python:3.12-slim",
            "INSTALL_CHANNELS_EXTRA",
            "--profile team",
            "--profile pi",
            "--profile federation",
            "--profile channels",
            "--driver pi",
            "models.json",
            "BROWSER_HUB_GOOGLE_POLICY=dedicated_only",
            "discord",
            "slack",
            "dingtalk",
            "wecom",
            "weixin",
            "feishu",
            "email",
            "webhook",
            "telegram",
        ):
            self.assertIn(expected, doc, f"docs/AI-INSTALL.md missing alignment reference: {expected}")
        self.assertNotRegex(doc, r"/home/[a-zA-Z0-9_-]+")

    def test_truth_source_registrations(self):
        scripts_dir = str(REPO_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import verify_gate  # noqa: E402

        for test_rel in ("tests/test_cli_doctor.py", "tests/test_docker_stack.py"):
            self.assertIn(test_rel, verify_gate.BRIDGE_TEST_FILES)
            self.assertIn(test_rel, verify_gate.SECURITY_TEST_FILES)

        export_py = REPO_ROOT / "scripts/export_public.py"
        if export_py.is_file():
            import export_public  # noqa: E402

            self.assertIn("tests/test_cli_doctor.py", export_public.CORE_SYNC_EXACT)
            self.assertIn("tests/test_docker_stack.py", export_public.CORE_SYNC_EXACT)


if __name__ == "__main__":
    unittest.main()
