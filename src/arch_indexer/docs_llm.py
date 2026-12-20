"""Stdlib HTTP client for OpenAI-compatible, Gemini, and Anthropic LLM endpoints."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_TIMEOUT_S: float = 120.0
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
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> LLMConfig:
    """Resolve provider, model, base URL, and API key from arguments and environment."""
    raw_provider = (provider or os.environ.get("ARCH_INDEXER_LLM_PROVIDER", "")).strip().lower()
    explicit_base = (base_url or os.environ.get("ARCH_INDEXER_LLM_BASE_URL", "")).strip()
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
    resolved_key = (api_key or os.environ.get("ARCH_INDEXER_LLM_API_KEY", "")).strip()
    if not resolved_key:
        for env_name in key_envs[raw_provider]:
            resolved_key = os.environ.get(env_name, "").strip()
            if resolved_key:
                break

    resolved_base = _validate_base_url(raw_base or _DEFAULT_BASE_URLS[raw_provider])
    if not resolved_key and not raw_base:
        raise LLMConfigError(f"Missing API key for LLM provider {raw_provider!r}.")
    resolved_model = (
        model or os.environ.get("ARCH_INDEXER_LLM_MODEL", "") or _DEFAULT_MODELS[raw_provider]
    ).strip()
    return LLMConfig(
        provider=raw_provider,
        model=resolved_model,
        api_key=resolved_key,
        base_url=resolved_base,
        timeout_s=timeout_s,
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


def call_llm(config: LLMConfig, *, system: str, prompt: str) -> str:
    """Send a single completion request using stdlib ``urllib.request``."""
    url, headers, body = _build_request(config, system, prompt)
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=config.timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise LLMRequestError(f"LLM HTTP {exc.code} from {config.provider}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LLMRequestError(f"LLM request failed ({config.provider}): {exc}") from exc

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
        return text
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise LLMRequestError(f"Invalid {config.provider} response: {exc}") from exc
