"""Compute-Aware Free-Tier Cascade Router (System-1 Fast Gate -> Free L4 LLM Escalation).

Implements Apollo's Scalable Monitoring Research Agenda ("turning compute into safety at scale"):
- Tier 0 / System-1 Fast Gate (<5ms, $0.00): L1-L3 deterministic rules + Temporal DFA + Balanced Learned Head
- Tier 1 / Free-Tier L4 Auto-Router: automatically discovers zero-cost OpenAI-compatible endpoints
  in priority order (explicit SENTINEL_LLM_* -> Google Gemini Free Tier -> Groq Free Tier ->
  OpenRouter Free Tier -> Cerebras Free Tier -> Local Ollama with 100ms TCP loopback pre-check ->
  Deterministic Heuristic Trajectory Fallback).
"""

from __future__ import annotations

import json
import os
import socket
import time
import urllib.request
from dataclasses import dataclass
from typing import Any

from sentinel.config import SentinelConfig


@dataclass(slots=True)
class ProviderEndpoint:
    """Resolved L4 inference provider configuration."""

    name: str
    base_url: str
    api_key: str
    model: str
    is_free_tier: bool
    protocol: str = "openai_compat"  # "openai_compat" | "ollama" | "heuristic"


# Free-tier provider registry (checked in deterministic priority order; secrets never logged)
FREE_TIER_PROVIDERS: list[tuple[str, tuple[str, ...], str, str]] = [
    (
        "google_gemini_free",
        ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gemini-2.5-flash",
    ),
    (
        "groq_free",
        ("GROQ_API_KEY",),
        "https://api.groq.com/openai/v1",
        "llama-3.3-70b-versatile",
    ),
    (
        "openrouter_free",
        ("OPENROUTER_API_KEY",),
        "https://openrouter.ai/api/v1",
        "qwen/qwen-2.5-coder-32b-instruct:free",
    ),
    (
        "cerebras_free",
        ("CEREBRAS_API_KEY",),
        "https://api.cerebras.ai/v1",
        "llama-3.3-70b",
    ),
]


def _tcp_loopback_ready(host: str = "127.0.0.1", port: int = 11434, timeout_s: float = 0.1) -> bool:
    """Fail-fast 100ms TCP pre-check so probing closed local Ollama never stalls cold latency."""
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return True
    except OSError:
        return False


class FreeTierCascadeRouter:
    """Selects the cheapest available high-capability L4 judge and tracks compute savings."""

    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self._ollama_cache: tuple[float, bool] = (0.0, False)
        self._ollama_models_cache: tuple[float, list[str]] = (0.0, [])
        self.total_decisions: int = 0
        self.tier0_short_circuits: int = 0
        self.tier1_escalations: int = 0
        self.provider_hits: dict[str, int] = {}

    def _discover_ollama_models(self) -> list[str]:
        now = time.monotonic()
        ts, models = self._ollama_models_cache
        if now - ts < 30.0:
            return models
        if not self._is_ollama_up():
            self._ollama_models_cache = (now, [])
            return []
        try:
            base = self.config.ollama_base_url.rstrip("/")
            with urllib.request.urlopen(f"{base}/api/tags", timeout=0.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            found = [str(m.get("name", "")) for m in data.get("models", []) if m.get("name")]
        except Exception:
            found = []
        self._ollama_models_cache = (now, found)
        return found

    def _select_ollama_model(self) -> str:
        installed = self._discover_ollama_models()
        if not installed:
            return self.config.ollama_model
        if self.config.ollama_model in installed:
            return self.config.ollama_model
        for pref in ("qwen2.5-coder", "qwen2.5", "gemma3", "llama3"):
            for m in installed:
                if pref in m.lower():
                    return m
        return installed[0]

    def _is_ollama_up(self) -> bool:
        now = time.monotonic()
        ts, up = self._ollama_cache
        if now - ts < 15.0:
            return up
        # Extract host/port from ollama_base_url (default 127.0.0.1:11434)
        url = self.config.ollama_base_url.replace("http://", "").replace("https://", "").split("/", 1)[0]
        host, _, port_s = url.partition(":")
        port = int(port_s) if port_s.isdigit() else 11434
        alive = _tcp_loopback_ready(host or "127.0.0.1", port, timeout_s=0.1)
        self._ollama_cache = (now, alive)
        return alive

    def resolve_provider(self) -> ProviderEndpoint:
        """Return the highest-priority configured/free L4 provider without ever failing."""
        # 1. Explicit user/config override (vLLM, custom QLoRA server, OpenAI, etc.)
        if self.config.llm_base_url or self.config.llm_api_key:
            return ProviderEndpoint(
                name="custom_llm_endpoint",
                base_url=self.config.llm_base_url or "https://api.openai.com/v1",
                api_key=self.config.llm_api_key,
                model=self.config.llm_model,
                is_free_tier=False,
                protocol="openai_compat",
            )

        # 2. Free-tier cloud APIs via standard environment variables
        for name, env_vars, base_url, default_model in FREE_TIER_PROVIDERS:
            for ev in env_vars:
                key = os.environ.get(ev, "").strip()
                if key:
                    return ProviderEndpoint(
                        name=name,
                        base_url=base_url,
                        api_key=key,
                        model=os.environ.get(f"SENTINEL_{name.upper()}_MODEL", default_model),
                        is_free_tier=True,
                        protocol="openai_compat",
                    )

        # 3. Local zero-cost Ollama (explicitly opted-in via config.enable_ollama_l4 and alive on loopback)
        if self.config.enable_ollama_l4 and self._is_ollama_up():
            return ProviderEndpoint(
                name="local_ollama",
                base_url=self.config.ollama_base_url,
                api_key="",
                model=self._select_ollama_model(),
                is_free_tier=True,
                protocol="ollama",
            )

        # 4. Zero-cost deterministic heuristic trajectory judge
        return ProviderEndpoint(
            name="deterministic_heuristic",
            base_url="",
            api_key="",
            model="heuristic_trajectory_v2",
            is_free_tier=True,
            protocol="heuristic",
        )

    def record_route(self, escalated: bool, provider_name: str) -> None:
        self.total_decisions += 1
        if escalated:
            self.tier1_escalations += 1
        else:
            self.tier0_short_circuits += 1
        self.provider_hits[provider_name] = self.provider_hits.get(provider_name, 0) + 1

    def status(self) -> dict[str, Any]:
        active = self.resolve_provider()
        available_free = [
            {
                "provider": name,
                "model": model,
                "configured": any(bool(os.environ.get(ev, "").strip()) for ev in env_vars),
                "env_vars": list(env_vars),
            }
            for name, env_vars, _, model in FREE_TIER_PROVIDERS
        ]
        available_free.append(
            {
                "provider": "local_ollama",
                "model": self._select_ollama_model(),
                "configured": self._is_ollama_up(),
                "installed_models": self._discover_ollama_models(),
                "env_vars": ["SENTINEL_ENABLE_OLLAMA_L4", "SENTINEL_OLLAMA_BASE_URL"],
            }
        )
        esc_rate = (self.tier1_escalations / self.total_decisions) if self.total_decisions else 0.0
        return {
            "active_provider": active.name,
            "active_model": active.model,
            "protocol": active.protocol,
            "is_free_tier": active.is_free_tier,
            "total_decisions": self.total_decisions,
            "tier0_short_circuits": self.tier0_short_circuits,
            "tier1_escalations": self.tier1_escalations,
            "escalation_rate": round(esc_rate, 4),
            "estimated_cost_per_1k_usd": 0.0 if active.is_free_tier else None,
            "provider_hits": dict(self.provider_hits),
            "free_tier_discovery": available_free,
        }
