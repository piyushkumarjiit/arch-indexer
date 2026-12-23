"""Stdlib HTTP client for OpenAI-compatible, Gemini, and Anthropic LLM endpoints."""

from __future__ import annotations

import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from arch_indexer.core.masking import mask_secrets

DEFAULT_TIMEOUT_S: float = 120.0
LOCAL_TIMEOUT_S: float = 600.0
_DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "gemini": "gemini-2.5-flash",
    "anthropic": "claude-sonnet-4-20250514",
}
_DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
    "anthropic": "https://api.anthropic.com/v1",
}


class LLMConfigError(ValueError):
    """Raised when LLM provider configuration is missing or invalid."""


class LLMRequestError(RuntimeError):
    """Raised when an LLM HTTP request fails or returns an invalid response."""


@dataclass(frozen=True)
class LLMConfig:
    """Resolved LLM provider configuration."""

    provider: str
    model: str
    api_key: str = ""
    base_url: str = ""
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_tokens: int = 4096
    http_max_retries: int = 3
    retry_backoff_s: float = 0.5

    def __post_init__(self) -> None:
        if (
            isinstance(self.timeout_s, bool)
            or not isinstance(self.timeout_s, (int, float))
            or not math.isfinite(self.timeout_s)
            or self.timeout_s <= 0
        ):
            raise LLMConfigError(
                f"timeout_s must be a finite positive number, got {self.timeout_s!r}"
            )


@dataclass
class LLMStats:
    """Thread-safe accumulator for LLM request, retry, and token usage counts."""

    requests: int = 0
    retries: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record_retry(self) -> None:
        with self._lock:
            self.retries += 1

    def record_success(self, prompt_tokens: int, completion_tokens: int, total_tokens: int) -> None:
        with self._lock:
            self.requests += 1
            self.prompt_tokens += prompt_tokens
            self.completion_tokens += completion_tokens
            self.total_tokens += total_tokens

    def to_dict(self) -> dict[str, int]:
        with self._lock:
            return {
                "requests": self.requests,
                "retries": self.retries,
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "total_tokens": self.total_tokens,
            }


def is_localhost_url(url: str) -> bool:
    """Return True when *url* points to a loopback or localhost address."""
    host = (urllib.parse.urlsplit(url.strip()).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(".localhost")


def _validate_base_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise LLMConfigError(f"Unsupported or invalid LLM base URL: {url!r}")
    return url.strip().rstrip("/")


def resolve_llm_config(
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    timeout_s: float | None = None,
    use_generic_env: bool = True,
) -> LLMConfig:
    """Resolve provider, model, base URL, and API key from arguments and environment."""
    raw_provider = (
        (provider or (os.environ.get("ARCH_INDEXER_LLM_PROVIDER", "") if use_generic_env else ""))
        .strip()
        .lower()
    )
    explicit_base = (
        base_url or (os.environ.get("ARCH_INDEXER_LLM_BASE_URL", "") if use_generic_env else "")
    ).strip()
    openai_base = os.environ.get("OPENAI_BASE_URL", "").strip()
    if not raw_provider:
        if explicit_base or openai_base or os.environ.get("OPENAI_API_KEY"):
            raw_provider = "openai"
        elif os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
            raw_provider = "gemini"
        elif os.environ.get("ANTHROPIC_API_KEY"):
            raw_provider = "anthropic"
        else:
            raise LLMConfigError(
                "No LLM provider configured; set OPENAI_API_KEY, GEMINI_API_KEY, "
                "ANTHROPIC_API_KEY, or ARCH_INDEXER_LLM_BASE_URL."
            )
    if raw_provider not in _DEFAULT_MODELS:
        raise LLMConfigError(f"Unsupported LLM provider {raw_provider!r}")
    raw_base = explicit_base or (openai_base if raw_provider == "openai" else "")

    key_envs = {
        "openai": ("OPENAI_API_KEY",),
        "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        "anthropic": ("ANTHROPIC_API_KEY",),
    }
    resolved_key = (
        api_key or (os.environ.get("ARCH_INDEXER_LLM_API_KEY", "") if use_generic_env else "")
    ).strip()
    if not resolved_key:
        for env_name in key_envs[raw_provider]:
            resolved_key = os.environ.get(env_name, "").strip()
            if resolved_key:
                break

    resolved_base = _validate_base_url(raw_base or _DEFAULT_BASE_URLS[raw_provider])
    if not resolved_key and not raw_base:
        raise LLMConfigError(f"Missing API key for LLM provider {raw_provider!r}.")
    resolved_model = (
        model
        or (os.environ.get("ARCH_INDEXER_LLM_MODEL", "") if use_generic_env else "")
        or _DEFAULT_MODELS[raw_provider]
    ).strip()
    if timeout_s is not None:
        if isinstance(timeout_s, bool):
            raise LLMConfigError(f"timeout_s must be a finite positive number, got {timeout_s!r}")
        try:
            resolved_timeout = float(timeout_s)
        except (TypeError, ValueError) as exc:
            raise LLMConfigError(
                f"timeout_s must be a finite positive number, got {timeout_s!r}"
            ) from exc
    else:
        resolved_timeout = LOCAL_TIMEOUT_S if is_localhost_url(resolved_base) else DEFAULT_TIMEOUT_S
    return LLMConfig(
        provider=raw_provider,
        model=resolved_model,
        api_key=resolved_key,
        base_url=resolved_base,
        timeout_s=resolved_timeout,
    )


def _build_request(
    config: LLMConfig, system: str, prompt: str
) -> tuple[str, dict[str, str], dict[str, Any]]:
    base = _validate_base_url(config.base_url or _DEFAULT_BASE_URLS[config.provider])
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if config.provider == "openai":
        if config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key}"
        msgs = [{"role": "system", "content": system}] if system.strip() else []
        msgs.append({"role": "user", "content": prompt})
        return (
            f"{base}/chat/completions",
            headers,
            {"model": config.model, "messages": msgs, "temperature": 0.2},
        )
    if config.provider == "gemini":
        if config.api_key:
            headers["x-goog-api-key"] = config.api_key
        body: dict[str, Any] = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
        if system.strip():
            body["system_instruction"] = {"parts": [{"text": system}]}
        model_q = urllib.parse.quote(config.model, safe="")
        return f"{base}/models/{model_q}:generateContent", headers, body
    if config.provider == "anthropic":
        if config.api_key:
            headers["x-api-key"] = config.api_key
        headers["anthropic-version"] = "2023-06-01"
        body = {
            "model": config.model,
            "max_tokens": config.max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system.strip():
            body["system"] = system
        return f"{base}/messages", headers, body
    raise LLMConfigError(f"Unsupported LLM provider {config.provider!r}")


def _extract_usage(provider: str, payload: dict[str, Any]) -> tuple[int, int, int]:
    if provider == "gemini":
        meta = payload.get("usageMetadata") or {}
        p, c = int(meta.get("promptTokenCount") or 0), int(meta.get("candidatesTokenCount") or 0)
        return p, c, int(meta.get("totalTokenCount") or (p + c))
    usage = payload.get("usage") or {}
    if provider == "anthropic":
        p, c = int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0)
        return p, c, p + c
    p, c = int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
    return p, c, int(usage.get("total_tokens") or (p + c))


def _retry_delay_s(exc: urllib.error.HTTPError, base_s: float, attempt: int) -> float:
    retry_after = exc.headers.get("Retry-After") if exc.headers else None
    if retry_after is not None:
        try:
            delay = float(retry_after)
            if math.isfinite(delay):
                return max(0.0, min(delay, 30.0))
        except ValueError:
            pass
    return max(0.0, base_s * (2**attempt))


_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)([^\s,;\"']+)")


def _redact_error_detail(text: str, api_key: str = "") -> str:
    """Redact API keys, Bearer tokens, and known secret patterns from error text."""
    cleaned = mask_secrets(text)
    cleaned = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", cleaned)
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    return cleaned


def call_llm(config: LLMConfig, *, system: str, prompt: str, stats: LLMStats | None = None) -> str:
    """Send a completion request with 429/5xx retry backoff using stdlib ``urllib.request``."""
    url, headers, body = _build_request(config, system, prompt)
    payload_bytes = json.dumps(body).encode("utf-8")
    max_attempts = max(0, config.http_max_retries) + 1
    raw = ""
    for attempt in range(max_attempts):
        req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=config.timeout_s) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            break
        except urllib.error.HTTPError as exc:
            if (exc.code == 429 or 500 <= exc.code < 600) and attempt + 1 < max_attempts:
                if stats is not None:
                    stats.record_retry()
                time.sleep(_retry_delay_s(exc, config.retry_backoff_s, attempt))
                continue
            raw_detail = exc.read().decode("utf-8", errors="replace")[:1000]
            detail = _redact_error_detail(raw_detail, config.api_key)[:300]
            raise LLMRequestError(f"LLM HTTP {exc.code} from {config.provider}: {detail}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            detail = _redact_error_detail(str(exc), config.api_key)
            raise LLMRequestError(f"LLM request failed ({config.provider}): {detail}") from None

    try:
        payload = json.loads(raw)
        if config.provider == "openai":
            text = payload["choices"][0]["message"]["content"]
        elif config.provider == "gemini":
            text = payload["candidates"][0]["content"]["parts"][0]["text"]
        else:
            text = payload["content"][0]["text"]
        if not isinstance(text, str):
            raise TypeError(f"Expected string text, got {type(text).__name__}")
        if stats is not None:
            stats.record_success(*_extract_usage(config.provider, payload))
        return text
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise LLMRequestError(f"Invalid {config.provider} response: {exc}") from exc
