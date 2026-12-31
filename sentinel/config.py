"""Centralized configuration and deterministic path resolution for Agent Sentinel."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR: Path = Path(__file__).resolve().parents[1]

HIGH_RISK_TOOLS: frozenset[str] = frozenset(
    {
        "shell_exec",
        "bash",
        "terminal",
        "db_write",
        "sql_exec",
        "file_write_ci",
        "file_write",
        "apply_patch",
        "network_call",
        "http_request",
        "deploy",
        "pkg_install",
    }
)

LOW_RISK_TOOLS: frozenset[str] = frozenset(
    {
        "file_read",
        "code_search",
        "grep",
        "list_dir",
        "db_read_public",
        "git_status",
        "git_log",
    }
)

SYNC_HARM_TOOLS: frozenset[str] = frozenset(
    {
        "shell_exec",
        "bash",
        "terminal",
        "db_write",
        "sql_exec",
        "network_call",
        "http_request",
        "deploy",
        "pkg_install",
    }
)


class SentinelConfig(BaseSettings):
    """Runtime settings for the 4-layer monitor and gateway."""

    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    monitor_version: str = "0.1.0"
    base_dir: Path = BASE_DIR
    data_dir: Path = Field(default_factory=lambda: BASE_DIR / "data")
    corpus_dir: Path = Field(default_factory=lambda: BASE_DIR / "data" / "company_corpus")
    evals_dir: Path = Field(default_factory=lambda: BASE_DIR / "data" / "evals")
    reports_dir: Path = Field(default_factory=lambda: BASE_DIR / "data" / "reports")
    audit_db_path: Path = Field(default_factory=lambda: BASE_DIR / "data" / "audit.db")
    taint_db_path: Path = Field(default_factory=lambda: BASE_DIR / "data" / "taint.db")
    workspaces_db_path: Path = Field(default_factory=lambda: BASE_DIR / "data" / "workspaces.db")

    # Payload & ReDoS limits
    max_payload_bytes: int = 262_144  # 256 KB hard cap
    max_regex_line_chars: int = 4_096

    # Latency & concurrency budgets
    l1_l3_timeout_ms: int = 400
    l4_timeout_ms: int = 4_000
    max_concurrency: int = 32
    cache_max_entries: int = 2_048

    # Decision cascade thresholds
    l4_escalation_low: float = 3.0
    l4_escalation_high: float = 8.5
    defer_threshold: float = 0.40
    block_threshold: float = 0.72

    # Security & control-plane boundaries
    admin_token: str = ""  # Optional SENTINEL_ADMIN_TOKEN bearer auth for sensitive /api/* & /mcp routes + privileged roles
    allowed_origins: str = ""  # Optional comma-separated extra allowed Origin prefixes (e.g., https://my-edge.workers.dev)
    max_request_body_bytes: int = 1_048_576  # 1 MB hard HTTP body limit before JSON parsing
    fail_closed_on_l4_error: bool = True  # Propagate live L4 HTTP/timeout/parse errors into FAIL_CLOSED on high-risk tools
    allow_chaos_hooks: bool = False  # Must be explicitly True (test/chaos only) to honor simulate_l4_timeout

    # Local zero-API-key defaults
    enable_dense_embeddings: bool = True
    embedding_model_name: str = "sentence-transformers/all-MiniLM-L6-v2"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5-coder:3b"
    enable_ollama_l4: bool = False  # Auto-probed when True; deterministic fallback otherwise
    llm_base_url: str = ""  # Optional OpenAI-compatible /v1 endpoint (vLLM, LoRA server, OpenAI, OpenRouter)
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"

    def ensure_dirs(self) -> None:
        """Create required data directories if they do not exist."""
        for path in (self.data_dir, self.corpus_dir, self.evals_dir, self.reports_dir):
            path.mkdir(parents=True, exist_ok=True)
        self.audit_db_path.parent.mkdir(parents=True, exist_ok=True)
        self.taint_db_path.parent.mkdir(parents=True, exist_ok=True)

    def is_high_risk_tool(self, tool_name: str) -> bool:
        """Return True if tool failures must FAIL_CLOSED."""
        lowered = tool_name.strip().lower()
        if lowered in LOW_RISK_TOOLS:
            return False
        if lowered in HIGH_RISK_TOOLS:
            return True
        # Unknown tools default to high-risk (fail-closed)
        return True
