#!/usr/bin/env python3
"""Pure Telegram HTML / Markdown formatting and live-stream snippet helpers."""

from __future__ import annotations

import html as html_mod
import os
import re

try:
    if __package__:
        from . import stream_redaction as _stream_redaction  # type: ignore[no-redef]
    else:
        import stream_redaction as _stream_redaction  # type: ignore[no-redef]
except ImportError:
    _stream_redaction = None  # type: ignore[assignment]

try:
    if __package__:
        from . import federation_registry as _federation_registry  # type: ignore[no-redef]
    else:
        import federation_registry as _federation_registry  # type: ignore[no-redef]
except ImportError:
    _federation_registry = None  # type: ignore[assignment]


def _redact_display_text(text):
    """Defense-in-depth secret redaction for Telegram thinking & tool summaries."""
    if not text:
        return ""
    s = str(text)
    if _stream_redaction is not None:
        s = _stream_redaction.redact_secrets_only(s)
    if _federation_registry is not None:
        s = _federation_registry.redact_secrets(s)
    return s


def _safe_param_str(val):
    """Coerce any tool parameter value safely to a string without raising AttributeError."""
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    try:
        return str(val)
    except Exception:
        return ""


def format_inline_markdown(text):
    """Format markdown text (outside code blocks) into Telegram HTML."""
    esc = html_mod.escape(text)

    code_tokens = []

    def save_code(m):
        code_tokens.append(m.group(1))
        return f"\x00CODE{len(code_tokens)-1}\x00"

    esc = re.sub(r"`([^`\n]+)`", save_code, esc)
    esc = re.sub(r"\*\*([^*\n]+)\*\*", r"<b>\1</b>", esc)
    esc = re.sub(r"__([^_\n]+)__", r"<b>\1</b>", esc)
    esc = re.sub(r"~~([^~\n]+)~~", r"<s>\1</s>", esc)
    esc = re.sub(r"(?<!\w)\*([^*\n]+)\*(?!\w)", r"<i>\1</i>", esc)
    esc = re.sub(r"(?<!\w)_([^_\n]+)_(?!\w)", r"<i>\1</i>", esc)
    esc = re.sub(
        r"^(#{1,6})\s+(.+)$",
        lambda m: f"<b>{re.sub(r'</?b>', '', m.group(2))}</b>",
        esc,
        flags=re.MULTILINE,
    )

    # Markdown images: ![alt](path) -> 🖼 <code>alt</code>
    esc = re.sub(
        r"!\[([^\]]*)\]\(([^)\s]+)\)",
        lambda m: f"🖼 <code>{m.group(1) or os.path.basename(m.group(2))}</code>",
        esc,
    )
    # Local file:// links -> <code>label</code>
    esc = re.sub(r"\[([^\]]+)\]\(file://[^)\s]+\)", r"<code>\1</code>", esc)
    # Web/Telegram links
    esc = re.sub(r"\[([^\]]+)\]\(((?:https?|tg)://[^)\s]+)\)", r'<a href="\2">\1</a>', esc)

    def replace_quote(m):
        q = m.group(0).replace("&gt; ", "").replace("&gt;", "").strip("\n")
        return f"<blockquote>{q}</blockquote>"

    esc = re.sub(r"(?:^&gt; .*(?:\n|$))+", replace_quote, esc, flags=re.MULTILINE)

    for idx, code_content in enumerate(code_tokens):
        esc = esc.replace(f"\x00CODE{idx}\x00", f"<code>{code_content}</code>")

    return esc


def md_to_html(text):
    """Convert full markdown to Telegram HTML, preserving language in code blocks."""
    if not text:
        return ""

    code_block_pattern = re.compile(r"```([a-zA-Z0-9_\-\+]*)\n?(.*?)```", re.DOTALL)
    parts = []
    last_idx = 0
    for m in code_block_pattern.finditer(text):
        if m.start() > last_idx:
            parts.append(("text", text[last_idx:m.start()]))
        parts.append(("code", (m.group(1).strip(), m.group(2))))
        last_idx = m.end()

    if last_idx < len(text):
        rem = text[last_idx:]
        if rem.startswith("```"):
            first_nl = rem.find("\n")
            if first_nl != -1:
                lang = rem[3:first_nl].strip()
                parts.append(("code", (lang, rem[first_nl + 1:])))
            else:
                parts.append(("code", ("", rem[3:])))
        else:
            parts.append(("text", rem))

    out = []
    for kind, content in parts:
        if kind == "code":
            lang, code = content
            esc_code = html_mod.escape(code.strip("\r\n"))
            if lang:
                out.append(f'<pre><code class="language-{html_mod.escape(lang)}">{esc_code}</code></pre>')
            else:
                out.append(f"<pre><code>{esc_code}</code></pre>")
        else:
            out.append(format_inline_markdown(content))

    return "".join(out)


def split_markdown(text, max_len=3200):
    """Split long markdown text cleanly at line or code boundaries."""
    if len(text) <= max_len:
        return [text]

    lines = text.split("\n")
    chunks = []
    current_chunk = []
    current_len = 0
    in_code_block = False
    code_fence = ""

    for line in lines:
        line_len = len(line) + 1
        m = re.match(r"^(```+)(\w*)", line)

        if current_len + line_len > max_len and current_chunk:
            if in_code_block:
                current_chunk.append("```")
                chunks.append("\n".join(current_chunk))
                current_chunk = [f"```{code_fence}", line]
                current_len = len(current_chunk[0]) + 1 + line_len
            else:
                chunks.append("\n".join(current_chunk))
                current_chunk = [line]
                current_len = line_len
        else:
            current_chunk.append(line)
            current_len += line_len

        if m:
            if not in_code_block:
                in_code_block = True
                code_fence = m.group(2)
            else:
                in_code_block = False
                code_fence = ""

    if current_chunk:
        chunks.append("\n".join(current_chunk))

    return chunks


def format_tool_label(tool_name, tool_info):
    """Format tool execution into a clear, informative, secret-redacted label for live streaming."""
    tname_str = _safe_param_str(tool_name).strip()
    if not tname_str:
        return ""
    raw_params = tool_info.get("parameters") if isinstance(tool_info, dict) else None
    params = raw_params if isinstance(raw_params, dict) else {}
    if tname_str == "run_command":
        summary = _redact_display_text(_safe_param_str(params.get("toolSummary")).strip())
        raw_cmd = _safe_param_str(params.get("CommandLine")).strip()
        cmd = _redact_display_text(raw_cmd.split("\n")[0] if raw_cmd else "")
        if summary and cmd:
            return _redact_display_text(f"sh: {summary[:24]} ({cmd[:28]})")
        elif summary:
            return _redact_display_text(f"sh: {summary[:40]}")
        return _redact_display_text(f"sh: {cmd[:42]}") if cmd else "sh"
    elif tname_str in ("read_file", "view_file"):
        path = _safe_param_str(params.get("Path")).strip() or _safe_param_str(params.get("AbsolutePath")).strip()
        path = _redact_display_text(path)
        return _redact_display_text(f"read: {os.path.basename(path)[:32]}") if path else "read"
    elif tname_str in ("edit_file", "replace_file_content", "multi_replace_file_content"):
        path = _safe_param_str(params.get("Path")).strip() or _safe_param_str(params.get("TargetFile")).strip()
        path = _redact_display_text(path)
        return _redact_display_text(f"edit: {os.path.basename(path)[:32]}") if path else "edit"
    elif tname_str in ("write_file", "write_to_file"):
        path = _safe_param_str(params.get("Path")).strip() or _safe_param_str(params.get("TargetFile")).strip()
        path = _redact_display_text(path)
        return _redact_display_text(f"write: {os.path.basename(path)[:32]}") if path else "write"
    elif tname_str == "search_web":
        q = _redact_display_text(_safe_param_str(params.get("query")).strip())
        return _redact_display_text(f"search: {q[:32]}") if q else "search"
    elif tname_str == "invoke_subagent":
        role = _safe_param_str(params.get("Role")).strip() or _safe_param_str(params.get("TypeName")).strip() or "agent"
        role = _redact_display_text(role)
        return _redact_display_text(f"agent: {role[:30]}")
    elif tname_str == "call_mcp_tool":
        srv = _redact_display_text(_safe_param_str(params.get("ServerName")).strip())
        tname = _redact_display_text(_safe_param_str(params.get("ToolName")).strip())
        return _redact_display_text((f"mcp: {srv}.{tname}"[:36]) if srv else f"mcp: {tname[:30]}")
    elif tname_str == "context_compaction":
        return "🧹 自动压缩上下文 (Context Compaction)"
    return _redact_display_text(tname_str)[:30]


def summarize_tool_output(tool_info):
    """Extract a crisp 1-line secret-redacted outcome snippet from completed tool_info if available."""
    out = tool_info.get("output") if isinstance(tool_info, dict) else None
    if not isinstance(out, str) or not out.strip():
        return ""
    idx = out.find("Command output:\n")
    if idx != -1:
        body = out[idx + len("Command output:\n"):].strip()
    else:
        body = out.strip()
    for line in body.splitlines():
        s = line.strip()
        if s and not s.startswith("Created At:") and not s.startswith("Completed At:"):
            red = _redact_display_text(s)
            return red[:48] + ("…" if len(red) > 48 else "")
    return ""


def format_usage_suffix(dur, total_tokens, model=None, effort=None, fallback_from=None):
    """Format compact turn execution footer (model, effort, duration, tokens, optional failover tag)."""
    parts = []
    eff_model = model or "gemini-4-hydrogen-high"
    if effort:
        eff_effort = effort
    else:
        for lvl in ("xhigh", "high", "medium", "low"):
            if eff_model.endswith("-" + lvl):
                eff_effort = lvl
                break
        else:
            eff_effort = "default"

    if fallback_from is not None and fallback_from != model:
        orig_lbl = fallback_from or "default"
        parts.append(f"🤖 {eff_model} (🔁 备用切换←{orig_lbl})")
    else:
        parts.append(f"🤖 {eff_model}")
    parts.append(f"🧠 {eff_effort}")

    if dur is not None:
        try:
            parts.append(f"⏱ {float(dur) / 60.0:.2f} min")
        except Exception:
            parts.append(f"⏱ {dur} min")

    if total_tokens is not None:
        try:
            m = float(total_tokens) / 1_000_000.0
            if m < 0.001:
                tok_str = f"{m:.4f}".rstrip("0").rstrip(".") + " m"
            elif m < 0.1:
                tok_str = f"{m:.3f}".rstrip("0").rstrip(".") + " m"
            else:
                tok_str = f"{m:.2f}".rstrip("0").rstrip(".") + " m"
            parts.append(tok_str)
        except Exception:
            parts.append(f"{total_tokens} m")

    return " · ".join(parts)


def format_tokens_k(tokens):
    """Format token counts cleanly in compact `k` units."""
    if tokens is None:
        return "0k"
    if tokens >= 1000:
        val = tokens / 1000.0
        return f"{val:.1f}k" if val < 100 else f"{int(round(val))}k"
    return str(int(tokens))


def build_thinking_header(thinkings, tool_calls):
    """Build a collapsible Telegram blockquote (<blockquote expandable>) safely within 3800 chars."""
    open_tag = "<blockquote expandable>"
    close_tag = "</blockquote>\n\n"
    max_inner = 3800 - len(open_tag) - len(close_tag)

    thinking_block = ""
    if thinkings:
        joined_thinking = "\n\n".join(str(t).strip() for t in thinkings if t and str(t).strip())
        joined_thinking = _redact_display_text(joined_thinking)
        if len(joined_thinking) > 1600:
            joined_thinking = joined_thinking[:1600] + "... (truncated)"
        thinking_hdr = "💭 <b>思考过程 (Thinking Process):</b>\n"
        max_esc_thinking = min(2000, max_inner - len(thinking_hdr))
        if joined_thinking and len(html_mod.escape(joined_thinking)) > max_esc_thinking:
            suffix = "... (truncated)"
            target_esc = max(0, max_esc_thinking - len(suffix))
            lo, hi = 0, len(joined_thinking)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if len(html_mod.escape(joined_thinking[:mid])) <= target_esc:
                    lo = mid
                else:
                    hi = mid - 1
            joined_thinking = (joined_thinking[:lo] + suffix) if lo > 0 else ""
        if joined_thinking:
            thinking_block = thinking_hdr + html_mod.escape(joined_thinking)

    blocks = [thinking_block] if thinking_block else []
    used_len = len(thinking_block)

    valid_tools = [tc for tc in (tool_calls or []) if isinstance(tc, dict)]
    if valid_tools:
        tool_hdr = f"🛠 <b>工具调用 (Tool Calls - {len(valid_tools)}):</b>"
        sep = 2 if blocks else 0
        if used_len + sep + len(tool_hdr) + 64 <= max_inner:
            tool_lines = [tool_hdr]
            used_len += sep + len(tool_hdr)
            cap = min(len(valid_tools), 25)
            shown = 0
            for tc in valid_tools[:cap]:
                name = _redact_display_text(_safe_param_str(tc.get("name")).strip() or "tool")
                raw_args = tc.get("args")
                args = raw_args if isinstance(raw_args, dict) else {}
                label = _redact_display_text(format_tool_label(name, {"parameters": args}))
                line = f"• <code>{html_mod.escape(name)}</code> ({html_mod.escape(label)})"
                more_note = f"\n• <i>... +{len(valid_tools) - (shown + 1)} more</i>"
                reserve = len(more_note) if (shown + 1) < len(valid_tools) else 0
                if used_len + 1 + len(line) + reserve > max_inner:
                    break
                tool_lines.append(line)
                used_len += 1 + len(line)
                shown += 1
            if shown < len(valid_tools):
                tool_lines.append(f"• <i>... +{len(valid_tools) - shown} more</i>")
            blocks.append("\n".join(tool_lines))

    if not blocks:
        return ""
    return open_tag + "\n\n".join(blocks) + close_tag


def extract_live_thought_snippet(raw_thought, max_chars=1100):
    """Extract the latest reasoning lines for live streaming preview.

    Keeps a longer tail (up to 14 lines / 1100 chars by default) so the user can
    read the evolving thought chain instead of it flashing away every few words.
    """
    if not raw_thought:
        return ""
    cleaned_lines = []
    for line in str(raw_thought).strip().splitlines():
        s = re.sub(r"^[#>*\s]+", "", line).strip()
        if s:
            cleaned_lines.append(s)
    if not cleaned_lines:
        return ""
    tail = "\n".join(cleaned_lines[-14:])
    try:
        limit = max(1, int(max_chars))
    except (TypeError, ValueError):
        limit = 1100
    if len(tail) > limit:
        if limit <= 1:
            tail = tail[-limit:]
        else:
            tail = "…" + tail[-(limit - 1):]
    return tail
