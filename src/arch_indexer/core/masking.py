"""Secret-masking and descriptions.js serialization helpers."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from arch_indexer.viewer.renderer import safe_json_embed

_REDACTED = "[REDACTED]"

# Known high-confidence secret token formats
_TOKEN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pous]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    (
        "openai_or_stripe_key",
        re.compile(r"\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{20,}|[ps]k_live_[A-Za-z0-9]{16,})\b"),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "url_credentials",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"),
    ),
)

_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----")

_SECRET_KEY_WORDS = (
    r"password|passwd|pwd|secret|api_?key|apikey|auth_?token|access_?token|"
    r"refresh_?token|private_?key|client_?secret|jwt_?secret|signing_?key|"
    r"db_?pass(?:word)?|token"
)
# Identifier qualifiers that indicate a form/schema/UI/env-key reference rather than a secret name
_NON_SECRET_SUFFIX_RE = re.compile(
    r"(?:_field|_name|_label|_header|_param|_input|_type|_hint|_msg|_message|"
    r"_error|_placeholder|_pattern|_regex|_var|_env|_path|_url|_file)$",
    re.IGNORECASE,
)

# Quoted literal assignment: password = "x", "api_key": 'secret', secret := `abc`
_QUOTED_ASSIGN_RE = re.compile(
    rf"""(?P<prefix>(?:^|[^\w])(?:["']?(?P<key>[A-Za-z_][A-Za-z0-9_]*(?:{_SECRET_KEY_WORDS})|[A-Za-z0-9_]*?(?:{_SECRET_KEY_WORDS}))["']?)\s*(?::?=|:)\s*)(?P<quote>["'`])(?P<val>[^"'`\r\n]+)(?P=quote)""",
    re.IGNORECASE,
)

# .env / properties unquoted assignment: DB_PASSWORD=hunter2
_ENV_ASSIGN_RE = re.compile(
    rf"""^(?P<prefix>\s*(?:export\s+)?(?P<key>[A-Z][A-Z0-9_]*(?:{_SECRET_KEY_WORDS})[A-Z0-9_]*)\s*=\s*)(?P<val>[^\s#"'`][^\r\n#]*)$""",
    re.IGNORECASE,
)

_PLACEHOLDER_VAL_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|\*+|x{4,}|placeholder|changeme|example|your[_-].*)$",
    re.IGNORECASE,
)

_FIND_SECRETS_CANDIDATE_RE = re.compile(
    rf"(?:-----BEGIN |AKIA|ASIA|gh[pous]_|github_pat_|sk-|[ps]k_live_|xox[baprs]-|AIza|://|{_SECRET_KEY_WORDS})",
    re.IGNORECASE,
)


def _is_secret_key_name(key: str) -> bool:
    if _NON_SECRET_SUFFIX_RE.search(key):
        return False
    return bool(re.search(rf"(?:^|_)(?:{_SECRET_KEY_WORDS})$", key, re.IGNORECASE)) or bool(
        re.search(
            r"(?:password|passwd|secret|apikey|api_key|private_key|"
            r"client_secret|access_token|auth_token|jwt_secret)$",
            key,
            re.IGNORECASE,
        )
    )


def find_secrets(
    text: str, file_path: str = "", *, in_pem_block: bool = False
) -> list[dict[str, Any]]:
    """Detect hardcoded secret literals in source or config text (MIT floorplan port)."""
    del file_path
    findings: list[dict[str, Any]] = []
    if not text or (not in_pem_block and not _FIND_SECRETS_CANDIDATE_RE.search(text)):
        return findings

    lines = text.splitlines(keepends=True)
    has_pem = in_pem_block or ("-----BEGIN" in text)
    offset = 0
    if not has_pem:
        # Fast path: jump directly to lines containing a candidate match instead of
        # running _FIND_SECRETS_CANDIDATE_RE.search() on every single line.
        candidate_lines: set[int] = set()
        line_starts: list[int] = []
        pos = 0
        for raw_line in lines:
            line_starts.append(pos)
            pos += len(raw_line)
        from bisect import bisect_right

        for m in _FIND_SECRETS_CANDIDATE_RE.finditer(text):
            candidate_lines.add(bisect_right(line_starts, m.start()))
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        if not has_pem:
            if line_no not in candidate_lines:
                offset += len(raw_line)
                continue
        elif not in_pem_block and not _FIND_SECRETS_CANDIDATE_RE.search(line):
            offset += len(raw_line)
            continue
        if in_pem_block or _PEM_BEGIN_RE.search(line):
            in_pem_block = not bool(_PEM_END_RE.search(line))
            if line.strip():
                findings.append(
                    {
                        "line": line_no,
                        "kind": "private_key",
                        "start": offset,
                        "end": offset + len(line),
                        "match_text": line,
                    }
                )
            offset += len(raw_line)
            continue

        seen_spans: list[tuple[int, int]] = []

        for kind, pat in _TOKEN_SECRET_PATTERNS:
            for m in pat.finditer(line):
                if kind == "url_credentials":
                    pw = m.group(2)
                    if _PLACEHOLDER_VAL_RE.match(pw):
                        continue
                    s_start = offset + m.start(2)
                    s_end = offset + m.end(2)
                    val_text = pw
                else:
                    s_start = offset + m.start()
                    s_end = offset + m.end()
                    val_text = m.group(0)
                seen_spans.append((s_start, s_end))
                findings.append(
                    {
                        "line": line_no,
                        "kind": kind,
                        "start": s_start,
                        "end": s_end,
                        "match_text": val_text,
                    }
                )

        for m in _QUOTED_ASSIGN_RE.finditer(line):
            key = m.group("key")
            val = m.group("val")
            if not _is_secret_key_name(key):
                continue
            if not val.strip() or _PLACEHOLDER_VAL_RE.match(val.strip()):
                continue
            s_start = offset + m.start("val")
            s_end = offset + m.end("val")
            if any(a <= s_start and s_end <= b for a, b in seen_spans):
                continue
            seen_spans.append((s_start, s_end))
            findings.append(
                {
                    "line": line_no,
                    "kind": "hardcoded_secret",
                    "key": key,
                    "start": s_start,
                    "end": s_end,
                    "match_text": val,
                }
            )

        env_m = _ENV_ASSIGN_RE.match(line)
        if env_m:
            key = env_m.group("key")
            val = env_m.group("val").strip()
            # Ignore code expressions like FOO = bar.baz() or FOO = process.env.X
            is_code_expr = any(ch in val for ch in ("(", ")", ";")) or val.startswith(
                ("process.env", "os.environ", "os.getenv", "config.", "req.", "request.", "form.")
            )
            if (
                _is_secret_key_name(key)
                and val
                and not is_code_expr
                and not _PLACEHOLDER_VAL_RE.match(val)
            ):
                s_start = offset + env_m.start("val")
                s_end = offset + env_m.start("val") + len(val)
                if not any(a <= s_start and s_end <= b for a, b in seen_spans):
                    findings.append(
                        {
                            "line": line_no,
                            "kind": "env_secret",
                            "key": key,
                            "start": s_start,
                            "end": s_end,
                            "match_text": val,
                        }
                    )

        offset += len(raw_line)

    findings.sort(key=lambda item: (item["start"], item["end"]))
    return findings


def mask_secrets(text: str, file_path: str = "", *, in_pem_block: bool = False) -> str:
    """Replace detected secret literal values in ``text`` while preserving line numbers."""
    findings = find_secrets(text, file_path=file_path, in_pem_block=in_pem_block)
    if not findings:
        return text
    out: list[str] = []
    cursor = 0
    for f in findings:
        start, end = int(f["start"]), int(f["end"])
        if start < cursor:
            continue
        out.append(text[cursor:start])
        out.append(_REDACTED)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def mask_secrets_span(
    lines: Sequence[str], start_line: int, end_line: int, file_path: str = ""
) -> str:
    """Mask secrets in a 1-based inclusive line span using whole-file PEM-block context."""
    start = max(1, start_line)
    end = min(len(lines), end_line)
    if end < start:
        return ""
    in_pem_block = False
    for line in lines[: start - 1]:
        if _PEM_BEGIN_RE.search(line):
            in_pem_block = not bool(_PEM_END_RE.search(line))
        elif in_pem_block and _PEM_END_RE.search(line):
            in_pem_block = False
    snippet = "\n".join(lines[start - 1 : end])
    return mask_secrets(snippet, file_path=file_path, in_pem_block=in_pem_block)


def write_descriptions_js(descriptions: Mapping[str, Any], js_path: Path) -> None:
    """Write the JSONP/script twin ``descriptions.js`` consumed by viewer v2."""
    js_path.parent.mkdir(parents=True, exist_ok=True)
    payload = safe_json_embed(descriptions, compact=True)
    js_path.write_text(f"window.__ARCH_DESCRIPTIONS__ = {payload};\n", encoding="utf-8")
