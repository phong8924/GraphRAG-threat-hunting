"""Configuration for Threat Hunting LLM connectors."""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parents[3]

LLMProviderType = Literal["ollama", "openai", "generic_openai"]


@dataclass
class LLMConfig:
    """Configures LLM connection and generation parameters."""

    provider: LLMProviderType = "generic_openai"
    model_name: str = ""
    base_url: str = "http://127.0.0.1:20128/v1"
    api_key: str = ""
    temperature: float = 0.0
    max_tokens: int = 2048
    timeout_seconds: float = 120.0
    max_retries: int = 1
    retry_delay_seconds: float = 2.0
    thinking: Literal["enabled", "disabled"] | None = None

    @classmethod
    def from_env(cls, *, require_credentials: bool = True,
                 load_env: bool | None = None, override_env: bool = False) -> LLMConfig:
        """Read process settings; load local credentials only for an explicit live path.

        Importing this module and offline callers never read the private file.
        Process settings take precedence unless the operator requests override.
        """
        should_load_env = require_credentials if load_env is None else load_env
        if should_load_env:
            load_dotenv(ROOT / ".env", override=override_env)
        provider = (
            os.environ.get("LLM_PROVIDER", "").strip().lower() or "generic_openai"
        )

        if provider not in ("openai", "generic_openai", "ollama"):
            raise ValueError("Invalid LLM_PROVIDER")

        model_name = os.environ.get("LLM_MODEL", "").strip()
        if not model_name and require_credentials:
            raise ValueError("Missing LLM_MODEL in .env")

        if provider == "ollama":
            host = (
                os.environ.get("OLLAMA_HOST", "").strip() or "http://localhost:11434"
            ).rstrip("/")
            base_url = f"{host}/v1"
            api_key = os.environ.get("OLLAMA_API_KEY", "").strip() or "ollama"
        else:
            base_url = (
                os.environ.get("LLM_BASE_URL", "").strip() or "http://127.0.0.1:20128/v1"
            ).rstrip("/")
            api_key = os.environ.get("LLM_API_KEY", "").strip()

            if not api_key and require_credentials:
                raise ValueError("Missing LLM_API_KEY in .env")

        thinking = os.environ.get("LLM_THINKING", "").strip().lower() or None
        if thinking not in (None, "enabled", "disabled"):
            raise ValueError("Invalid LLM_THINKING; use enabled, disabled or leave unset")

        temperature = float(os.environ.get("LLM_TEMPERATURE", "").strip() or "0.0")
        max_tokens = int(os.environ.get("LLM_MAX_TOKENS", "").strip() or "2048")
        timeout_seconds = float(os.environ.get("LLM_TIMEOUT_SECONDS", "").strip() or "120")
        max_retries = int(os.environ.get("LLM_MAX_RETRIES", "").strip() or "1")
        retry_delay_seconds = float(os.environ.get("LLM_RETRY_DELAY", "").strip() or "2.0")

        if not math.isfinite(temperature) or temperature < 0.0:
            raise ValueError("LLM_TEMPERATURE must be a finite nonnegative number")
        if max_tokens < 1:
            raise ValueError("LLM_MAX_TOKENS must be at least 1")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0.0:
            raise ValueError("LLM_TIMEOUT_SECONDS must be positive and finite")
        if max_retries < 1:
            raise ValueError("LLM_MAX_RETRIES must be at least 1")
        if not math.isfinite(retry_delay_seconds) or retry_delay_seconds < 0.0:
            raise ValueError("LLM_RETRY_DELAY must be finite and nonnegative")

        return cls(
            provider=provider,
            model_name=model_name,
            base_url=base_url,
            api_key=api_key,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            retry_delay_seconds=retry_delay_seconds,
            thinking=thinking,
        )
