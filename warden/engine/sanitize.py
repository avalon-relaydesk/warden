"""Zero-dependency CommonMark-level input sanitizer for Warden multi-repo AI Ops.

Defends against indirect Prompt Injection lethal trifecta:
1. GFM 0-pixel link reference definitions (`[//]: # (hidden instruction)`, `[ref]: url "title"`).
2. HTML comments (`<!-- ... -->`) and raw HTML blocks/tags (`<script>`, `<img>`, `<details>`).
3. ALL Markdown images (`![alt](url)`, `![alt][ref]`, `![alt][]`) — zero multimodal/OCR smuggling.
4. Non-whitelisted external links (only keeps same-repo GitHub links).
5. Unicode Bidi override/isolate (Trojan Source), zero-width chars, and Unicode Tag steganography.
6. Conservative BPE token budgeting with head+tail truncation and repeated stack-frame folding.
"""
from __future__ import annotations

import re
import secrets
from typing import Iterable


_STEGO_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u00ad\U000e0000-\U000e007f]"
)
_FENCE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_LINK_REF_DEF_SINGLE_RE = re.compile(r"^[ ]{0,3}\[[^\]]{1,512}\]:[ \t]*(?:\S.*)?$")
_LINK_REF_DEF_TITLE_CONT_RE = re.compile(
    r"""^[ ]{0,3}(?:"[^"\n]*"|'[^'\n]*'|\([^)\n]*\))[ \t]*$"""
)
_INLINE_COMMENT_REF_RE = re.compile(
    r"""\[//\]:[ \t]*(?:#|<>)[ \t]*(?:\([^)\n]*\)|"[^"\n]*"|'[^'\n]*')"""
)
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HTML_DANGEROUS_BLOCK_RE = re.compile(
    r"<(script|style|iframe|object|embed|svg|math|picture)\b[^>]*>[\s\S]*?</\1\s*>",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(
    r"</?[A-Za-z][A-Za-z0-9:-]*(?:\s+[^<>]*)?/?>|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>",
    re.IGNORECASE,
)
_REF_IMAGE_RE = re.compile(r"!\[[^\]]*\]\s*\[[^\]]*\]")
_REF_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\s*\[[^\]]*\]")
_AUTOLINK_RE = re.compile(r"<(https?://[^>\s]+)>", re.IGNORECASE)
_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]")
_ASCII_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_\u3400-\u9fff]")
_DIGEST_FORBIDDEN_RE = re.compile(r"[\r\n\[\]\(\)`*_<>#!|\\]")


def strip_unicode_stego(text: str) -> str:
    if not text:
        return ""
    return _STEGO_CHARS_RE.sub("", text)


def _strip_inline_images_and_links(text: str, *, allowed_repo_slug: str | None = None) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    allowed_prefix = (
        f"https://github.com/{allowed_repo_slug.strip('/').lower()}/"
        if allowed_repo_slug
        else None
    )

    while i < n:
        ch = text[i]
        if ch == "`":
            tick_end = i
            while tick_end < n and text[tick_end] == "`":
                tick_end += 1
            ticks = text[i:tick_end]
            close_idx = text.find(ticks, tick_end)
            if close_idx != -1:
                out.append(text[i : close_idx + len(ticks)])
                i = close_idx + len(ticks)
                continue
            out.append(ticks)
            i = tick_end
            continue

        is_image = ch == "!" and i + 1 < n and text[i + 1] == "["
        is_link = ch == "["
        if is_image or is_link:
            bracket_start = i + 1 if is_image else i
            j = bracket_start + 1
            depth = 1
            while j < n and depth > 0:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "[":
                    depth += 1
                elif text[j] == "]":
                    depth -= 1
                j += 1
            if depth == 0:
                label = text[bracket_start + 1 : j - 1]
                if j < n and text[j] == "(":
                    k = j + 1
                    pdepth = 1
                    while k < n and pdepth > 0:
                        if text[k] == "\\" and k + 1 < n:
                            k += 2
                            continue
                        if text[k] == "(":
                            pdepth += 1
                        elif text[k] == ")":
                            pdepth -= 1
                        k += 1
                    if pdepth == 0:
                        dest_raw = text[j + 1 : k - 1].strip()
                        if is_image:
                            i = k
                            continue
                        dest_url = dest_raw.split()[0].strip("<>") if dest_raw else ""
                        if allowed_prefix and dest_url.lower().startswith(allowed_prefix):
                            out.append(f"[{label}]({dest_url})")
                        else:
                            out.append(label)
                        i = k
                        continue
                elif is_image:
                    i = j
                    continue

        out.append(ch)
        i += 1
    return "".join(out)


def _sanitize_prose_chunk(chunk: str, *, allowed_repo_slug: str | None = None) -> str:
    text = _HTML_COMMENT_RE.sub("", chunk)
    text = _INLINE_COMMENT_REF_RE.sub("", text)
    text = _HTML_DANGEROUS_BLOCK_RE.sub("", text)

    kept_lines: list[str] = []
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if _LINK_REF_DEF_SINGLE_RE.match(line):
            idx += 1
            if idx < len(lines) and (
                line.rstrip().endswith(":") or _LINK_REF_DEF_TITLE_CONT_RE.match(lines[idx])
            ):
                idx += 1
                if idx < len(lines) and _LINK_REF_DEF_TITLE_CONT_RE.match(lines[idx]):
                    idx += 1
            continue
        kept_lines.append(line)
        idx += 1
    text = "\n".join(kept_lines)

    text = _REF_IMAGE_RE.sub("", text)
    text = _strip_inline_images_and_links(text, allowed_repo_slug=allowed_repo_slug)
    text = _REF_LINK_RE.sub(r"\1", text)

    def _autolink_repl(match: re.Match[str]) -> str:
        url = match.group(1)
        if allowed_repo_slug and url.lower().startswith(
            f"https://github.com/{allowed_repo_slug.strip('/').lower()}/"
        ):
            return url
        return ""

    text = _AUTOLINK_RE.sub(_autolink_repl, text)
    text = _HTML_TAG_RE.sub("", text)
    return text


def sanitize_markdown(text: str, *, allowed_repo_slug: str | None = None) -> str:
    if not text:
        return ""
    cleaned = strip_unicode_stego(text).replace("\r\n", "\n").replace("\r", "\n")

    result_parts: list[str] = []
    prose_buf: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in cleaned.splitlines():
        m = _FENCE_RE.match(line)
        if not in_fence:
            if m:
                if prose_buf:
                    result_parts.append(
                        _sanitize_prose_chunk("\n".join(prose_buf), allowed_repo_slug=allowed_repo_slug)
                    )
                    prose_buf.clear()
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                info = (
                    re.sub(r"[^A-Za-z0-9_+#.-]", "", (m.group(2) or "").strip().split()[0])
                    if (m.group(2) or "").strip()
                    else ""
                )
                result_parts.append(f"{fence_char * fence_len}{info}")
            else:
                prose_buf.append(line)
        else:
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len and not (m.group(2) or "").strip():
                in_fence = False
                result_parts.append(fence_char * fence_len)
            else:
                result_parts.append(line)

    if prose_buf:
        result_parts.append(
            _sanitize_prose_chunk("\n".join(prose_buf), allowed_repo_slug=allowed_repo_slug)
        )
    if in_fence:
        result_parts.append(fence_char * fence_len)

    merged = "\n".join(result_parts)
    return re.sub(r"\n{3,}", "\n\n", merged).strip()


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    utf8_bound = len(text.encode("utf-8")) // 2
    cjk_count = len(_CJK_RE.findall(text))
    ascii_tokens = len(_ASCII_TOKEN_RE.findall(text))
    formula_bound = int(cjk_count * 1.6 + ascii_tokens * 1.3)
    return max(utf8_bound, formula_bound, 1)


def fold_repeated_lines(text: str, *, max_repeat: int = 3) -> str:
    lines = text.splitlines()
    out: list[str] = []
    prev: str | None = None
    run = 0
    for line in lines:
        norm = line.strip()
        if norm and norm == prev:
            run += 1
            if run <= max_repeat:
                out.append(line)
            elif run == max_repeat + 1:
                out.append("  [... repeated lines folded ...]")
        else:
            prev = norm
            run = 1
            out.append(line)
    return "\n".join(out)


def truncate_tokens(text: str, *, max_tokens: int = 3500) -> str:
    folded = fold_repeated_lines(text)
    if estimate_tokens(folded) <= max_tokens:
        return folded
    if max_tokens <= 64:
        return folded[: max_tokens * 2]

    marker = "\n\n[... truncated to fit strict token budget ...]\n\n"
    target = max(max_tokens - 20, 32)
    head_budget = target // 2
    tail_budget = target - head_budget

    def _fit_prefix(s: str, tok_limit: int) -> str:
        lo, hi = 0, len(s)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if estimate_tokens(s[:mid]) <= tok_limit:
                lo = mid
            else:
                hi = mid - 1
        return s[:lo]

    def _fit_suffix(s: str, tok_limit: int) -> str:
        lo, hi = 0, len(s)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if estimate_tokens(s[len(s) - mid :]) <= tok_limit:
                lo = mid
            else:
                hi = mid - 1
        return s[len(s) - lo :] if lo > 0 else ""

    head = _fit_prefix(folded, head_budget).rstrip()
    tail = _fit_suffix(folded, tail_budget).lstrip()
    return f"{head}{marker}{tail}"


def sanitize_issue_context(
    body: str,
    comments: Iterable[str] = (),
    *,
    max_tokens: int = 3500,
    max_comments: int = 2,
    allowed_repo_slug: str | None = None,
) -> str:
    parts: list[str] = []
    clean_body = sanitize_markdown(body or "", allowed_repo_slug=allowed_repo_slug)
    if clean_body:
        parts.append(clean_body)
    recent = [c for c in comments if isinstance(c, str) and c.strip()][-max_comments:]
    for idx, comment in enumerate(recent, start=1):
        clean_c = sanitize_markdown(comment, allowed_repo_slug=allowed_repo_slug)
        if clean_c:
            parts.append(f"--- Recent Comment #{idx} ---\n{clean_c}")
    return truncate_tokens("\n\n".join(parts), max_tokens=max_tokens)


def sanitize_ci_log(raw_log: str, *, max_tokens: int = 1500, tail_lines: int = 40) -> str:
    if not raw_log:
        return ""
    lines = strip_unicode_stego(raw_log).replace("\r\n", "\n").splitlines()
    failed_headers = [
        line for line in lines if re.match(r"^(?:FAIL|ERROR|FAILED)[:\s]", line.strip())
    ][:20]
    tail = lines[-tail_lines:]
    extracted = "\n".join(failed_headers + ["--- Traceback Tail ---"] + tail)
    return truncate_tokens(sanitize_markdown(extracted), max_tokens=max_tokens)


def sanitize_title_for_digest(title: str, *, max_chars: int = 80) -> str:
    clean = strip_unicode_stego(title or "")
    clean = _DIGEST_FORBIDDEN_RE.sub(" ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    if len(clean) > max_chars:
        clean = clean[: max_chars - 1].rstrip() + "…"
    return clean


def wrap_untrusted(tag: str, content: str, *, nonce: str | None = None) -> tuple[str, str]:
    safe_tag = re.sub(r"[^a-zA-Z0-9_-]", "", tag) or "untrusted_data"
    tok = nonce or secrets.token_hex(16)
    neutralized = re.sub(rf"</\s*{re.escape(safe_tag)}\s*>", f"[/{safe_tag}]", content, flags=re.I)
    return f'<{safe_tag} nonce="{tok}">\n{neutralized}\n</{safe_tag}>', tok
