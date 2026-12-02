"""Touchmark settings: Stellar network, Soroban and audit."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import ClassVar

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .stellar.networks import TESTNET, NetworkGuardError, StellarNetwork, resolve_network

#: Default SQLite file when DATABASE_URL is unset or empty.
DEFAULT_DATABASE_FILE = "./data/touchmark.db"
#: Defaults from before the rename (local runs, Docker image). While one of them exists and
#: touchmark.db does not, the legacy file stays in use so existing data is not left behind.
LEGACY_DATABASE_FILES = ("./data/agentveritas-stellar.db", "./data/agentveritas.db")


def default_database_url() -> str:
    if not Path(DEFAULT_DATABASE_FILE).exists():
        legacy = [name for name in LEGACY_DATABASE_FILES if Path(name).is_file()]
        if legacy:
            return "sqlite:///" + max(legacy, key=lambda name: Path(name).stat().st_mtime)
    return "sqlite:///" + DEFAULT_DATABASE_FILE


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    stateless_studio: bool = False
    version: str = "0.3.0-stellar"
    admin_api_key: str = ""
    admin_rate_limit_per_minute: int = 60

    # LLM; privacy mode needs a separate opt-in.
    enable_sandbox_runtime: bool = False
    enable_brokered_runtime: bool = False
    audit_testnet_funding_secret: str = Field(default="", repr=False, exclude=True)
    runtime_api_key: str = ""
    checkout_quote_signing_key: str = ""
    # Official Testnet fulfillment is a separate opt-in persistent service.
    # Never enable the SQLite order worker on ephemeral serverless storage.
    enable_official_orders: bool = False
    official_orders_database: str = "./data/official-orders.db"
    official_orders_storage_durable: bool = False
    official_orders_local_pilot: bool = False
    enable_testnet_order_settlement: bool = False
    official_provider_secret: str = Field(default="", repr=False, exclude=True)
    official_evaluator_secret: str = Field(default="", repr=False, exclude=True)
    official_report_base_url: str = ""
    blob_read_write_token: str = Field(default="", repr=False, exclude=True)
    blob_store_id: str = ""
    sandbox_image: str = "vercel/sandbox/universal@sha256:c77f7436b9bc0a8b01ef7b09dbcea2de6a18a9fe2aafa89996d2da193da72cf0"
    enable_public_ai_review: bool = False
    llm_provider: str = ""
    llm_api_key: str = Field(default="", repr=False, exclude=True)
    ai_gateway_api_key: str = Field(default="", repr=False, exclude=True)
    vercel_oidc_token: str = Field(default="", repr=False, exclude=True)
    ai_review_api_key: str = Field(default="", repr=False, exclude=True)
    llm_model: str = "claude-sonnet-5-5"
    llm_base_url: str = ""
    llm_max_input_bytes: int = Field(default=28_000, ge=1_000, le=64_000)
    llm_max_output_tokens: int = Field(default=1800, ge=64, le=4096)
    llm_max_response_bytes: int = Field(default=128_000, ge=4096, le=256_000)
    llm_timeout_seconds: float = Field(default=20.0, ge=1.0, le=60.0)
    allow_external_llm_for_private_audits: bool = False
    # Deep review: grounded, tool-using Claude investigation (services/deep_review.py).
    # Runs only with per-request consent; the key comes from ANTHROPIC_API_KEY.
    # Read public ledger state (signers, thresholds, SEP-1, SEP-29) for supplied addresses.
    enable_onchain_verification: bool = False
    enable_deep_review: bool = False
    anthropic_api_key: str = Field(default="", repr=False, exclude=True,
                                   validation_alias=AliasChoices("anthropic_api_key", "anthropic_ai_key"))
    deep_review_model: str = "claude-sonnet-5-5"
    deep_review_effort: str = Field(default="medium", pattern="^(low|medium|high|xhigh|max)$")
    deep_review_max_turns: int = Field(default=24, ge=4, le=60)
    # 2 = an investigation pass plus a challenger pass that hunts for what the first missed.
    deep_review_passes: int = Field(default=2, ge=1, le=3)
    deep_review_timeout_seconds: float = Field(default=240.0, ge=30.0, le=900.0)
    # ledger: map every file in any language (services/file_map.py), investigate, then answer the
    # fixed check ledger (services/audit_ledger.py) group by group, then open every authority file
    # still unexamined. classic: investigate, challenge passes, then coverage passes over every file.
    deep_review_mode: str = Field(default="ledger", pattern="^(ledger|classic)$")
    # The file map reads every file once and records structure, not judgements: low effort suffices.
    deep_review_map_model: str = ""
    deep_review_map_effort: str = Field(default="low", pattern="^(low|medium|high|xhigh|max)$")
    # Independent re-check of each finding by a separate model call (services/finding_verifier.py).
    # On by default (it still needs an API key): a medium payment bypass that no verifier
    # checked holds back a pass, so without it a model-reviewed agent can never pass.
    # The model review costs money per audit. On the public demo it is limited per client per
    # hour, overall per hour and overall per day, in a durable store (services/rate_limit.py):
    # Vercel Blob when BLOB_READ_WRITE_TOKEN is set; process memory only off serverless.
    # auto | blob | memory | none. Without a durable store on serverless the model review is off.
    deep_review_limit_store: str = Field(default="auto", pattern="^(auto|blob|memory|none)$")
    deep_review_client_hourly_limit: int = Field(default=5, ge=0, le=1000)
    #: Testnet XLM a payer sends for an audited report (services/assay_book.py).
    #: Enter every demo audit in the assay book on Stellar testnet (ENABLE_ASSAY_BOOK=1).
    enable_assay_book: bool = False
    assay_price_xlm: str = "2"
    deep_review_hourly_limit: int = Field(default=60, ge=0, le=10_000)
    deep_review_daily_limit: int = Field(default=200, ge=0, le=100_000)
    #: Key for hashing client addresses in the allowance store; derived from the Blob token when empty.
    deep_review_rate_salt: str = Field(default="", repr=False, exclude=True)
    # Spend caps (services/review_budget.py). A review runs until it has read every source file;
    # nothing stops it on time. What stops it is money: per audit, the tokens the model
    # processed (input, cache writes, cache reads and output, as Anthropic reports them), their
    # cost at the prices below, and the number of files read; across the deployment, a daily
    # hard cost cap and a token budget (a secondary safety net), on top of the daily review
    # count. A cap that is hit ends the review cleanly, keeps every finding and lists each
    # file left unread with the cap that stopped it.
    # The defaults are sized so a 100-200 file agent repository completes with room to spare.
    deep_review_max_tokens_per_audit: int = Field(default=200_000_000, ge=0, le=2_000_000_000)
    deep_review_max_cost_usd_per_audit: float = Field(default=30.0, ge=0.0, le=10_000.0)
    deep_review_max_files_per_audit: int = Field(default=400, ge=0, le=5_000)
    deep_review_daily_token_budget: int = Field(default=600_000_000, ge=0, le=100_000_000_000)
    # USD all model reviews together may cost per UTC day, claimed in 0.25 USD create-only chunks
    # in the allowance store. Once used up, no model review starts that day (rules only).
    deep_review_daily_cost_usd: float = Field(default=100.0, ge=0.0, le=1_000.0)
    # USD per million tokens, used to turn measured usage into cost (Claude Sonnet 5.5 list prices).
    deep_review_price_input_per_mtok: float = Field(default=2.0, ge=0.0)
    deep_review_price_output_per_mtok: float = Field(default=10.0, ge=0.0)
    deep_review_price_cache_write_per_mtok: float = Field(default=2.5, ge=0.0)
    deep_review_price_cache_read_per_mtok: float = Field(default=0.2, ge=0.0)
    # Files a coverage pass is asked to read; coverage passes follow until every file is read.
    deep_review_files_per_pass: int = Field(default=10, ge=1, le=50)
    # One model request may take this long before it counts as hung; it is retried (with
    # backoff) this many times, and the review stops as unavailable only when every retry fails.
    deep_review_call_timeout_seconds: float = Field(default=120.0, ge=10.0, le=600.0)
    deep_review_call_retries: int = Field(default=2, ge=0, le=6)
    # Long audits run as a job of several requests ("legs") when one serverless invocation
    # cannot hold them (services/audit_jobs.py). A leg stops starting model calls this many
    # seconds after its request began, inside the 300 s function limit (vercel.json).
    demo_leg_seconds: float = Field(default=240.0, ge=30.0, le=780.0)
    demo_job_ttl_hours: float = Field(default=24.0, ge=1.0, le=168.0)
    enable_finding_verification: bool = True
    verifier_model: str = "claude-sonnet-5-5"
    verifier_effort: str = Field(default="medium", pattern="^(low|medium|high|xhigh|max)$")
    # Adversarial payloads go to a real endpoint only for an isolated target with explicit opt-in.
    enable_active_agent_probes: bool = False

    # Stellar network and Soroban contracts.
    stellar_network: str = TESTNET
    allow_mainnet: bool = False
    stellar_rpc_url: str = ""
    stellar_horizon_url: str = ""
    agent_registry_contract_id: str = ""
    audit_escrow_contract_id: str = ""
    sac_contract_id: str = ""
    # If empty, resolved from the asset type in the deployment manifest.
    escrow_asset_code: str = ""
    enable_audit_escrow: bool = False
    # Escrow, registry and agent-account calls are prepared for the user's wallet to sign. The
    # server signs only its own operator transactions: demo credentials, the assay book and
    # official order fulfilment.
    external_signing_required: bool = True

    # SEP web-session modules are independent of the core.
    sep10_web_auth_endpoint: str = ""
    sep45_web_auth_endpoint: str = ""

    # Report publishing and compliance.
    pinata_jwt: str = ""
    ipfs_gateway: str = "https://gateway.pinata.cloud/ipfs/"
    screening_provider: str = "none"
    screening_api_key: str = ""
    enable_ofac_screening: bool = True
    ofac_max_age_hours: float = 24.0

    # Economics are used only for the optional escrow.
    platform_fee_bps: int = 1500
    price_basic_usdc: float = 2.0
    price_deep_usdc: float = 25.0
    # Monitoring is free in the core validation flow. A paid product would need
    # a separate signed payment module and on-chain evidence.
    monitor_tick_price_usdc: float = 0.0
    swarm_stake_usdc: float = 5.0
    auditor_timeout_seconds: float = Field(default=30.0, ge=0.1, le=300.0)

    #: A SQL database (postgresql://…) for the durable objects a host without Vercel Blob
    #: keeps: assay-book reports and records, audit jobs and the model-review allowance
    #: (services/rate_limit.SqlStore). Empty: Vercel Blob when configured, else process memory.
    object_store_url: str = ""
    #: Empty means default_database_url(): touchmark.db, or a legacy file that already exists.
    database_url: str = ""
    data_dir: str = "./data"
    event_database: str = "./data/stellar-events.db"
    deployment_manifest: str = "./deployments/stellar-testnet.json"
    ingest_root: str = ""
    allow_local_path_ingest: bool = False
    max_ingest_bytes: int = 8_000_000

    @model_validator(mode="after")
    def _resolve_database_url(self) -> "Settings":
        if not self.database_url.strip():
            self.database_url = default_database_url()
        return self

    @property
    def network(self) -> StellarNetwork:
        return resolve_network(self.stellar_network, allow_mainnet=self.allow_mainnet)

    @property
    def network_or_none(self) -> StellarNetwork | None:
        try:
            return self.network
        except NetworkGuardError:
            return None

    @property
    def rpc_url(self) -> str:
        return self.stellar_rpc_url or (self.network_or_none.rpc_url if self.network_or_none else "")

    @property
    def horizon_url(self) -> str:
        return self.stellar_horizon_url or (
            self.network_or_none.horizon_url if self.network_or_none else ""
        )

    @property
    def network_passphrase(self) -> str:
        return self.network_or_none.passphrase if self.network_or_none else ""

    @property
    def explorer(self) -> str:
        return self.network_or_none.explorer if self.network_or_none else ""

    @property
    def is_testnet(self) -> bool:
        return bool(self.network_or_none and self.network_or_none.is_testnet)

    @property
    def rpc_enabled(self) -> bool:
        return bool(self.rpc_url)

    @property
    def chain_enabled(self) -> bool:
        """The backend has no signing; a prepared invocation is not on-chain success."""
        return False

    @property
    def audit_escrow_enabled(self) -> bool:
        return bool(
            self.enable_audit_escrow
            and self.audit_escrow_contract_id
            and self.sac_contract_id
        )

    @property
    def resolved_escrow_asset_code(self) -> str:
        """Resolve the active escrow unit from configuration or the release manifest.

        Persisted model fields keep the ``*_usdc`` name for backward compatibility, so
        when the real SAC is native XLM a separate, evidenced label is needed to avoid
        a false USDC settlement claim in the user interface.
        """
        if self.escrow_asset_code.strip():
            return self.escrow_asset_code.strip().upper()
        try:
            manifest = json.loads(self.deployment_manifest_path.read_text())
            asset = manifest.get("asset") or {}
            if (
                asset.get("contract_id") == self.sac_contract_id
                and asset.get("kind") == "native_xlm_sac"
            ):
                return "XLM"
        except (OSError, json.JSONDecodeError):
            pass
        return "SAC"

    @property
    def llm_enabled(self) -> bool:
        # Configuration is not proof of provider connectivity or available credit.
        return bool(self.llm_api_base and self.llm_model.strip() and self.llm_credential)

    @property
    def llm_credential(self) -> str:
        if self.llm_provider.lower() == "vercel":
            explicit = self.ai_gateway_api_key or self.llm_api_key
            if explicit:
                return explicit
            if os.getenv("VERCEL") == "1":
                # Functions receive a rotating request-context token; builds use
                # the environment. Resolve at call time, never cache or export it.
                try:
                    from vercel.oidc import get_vercel_oidc_token
                    return get_vercel_oidc_token()
                except Exception:
                    return ""
            return os.getenv("VERCEL_OIDC_TOKEN", "") or self.vercel_oidc_token
        return self.llm_api_key

    @property
    def llm_auth_mode(self) -> str:
        if not self.llm_credential:
            return "unconfigured"
        if self.llm_provider.lower() == "vercel" and not (self.ai_gateway_api_key or self.llm_api_key):
            return "vercel_oidc"
        return "api_key"

    @property
    def ipfs_enabled(self) -> bool:
        return bool(self.pinata_jwt)

    @property
    def screening_enabled(self) -> bool:
        return bool(
            self.screening_provider.lower() in ("trm", "elliptic", "chainalysis")
            and self.screening_api_key
        )

    @property
    def ofac_enabled(self) -> bool:
        return self.enable_ofac_screening

    LLM_BASES: ClassVar[dict[str, str]] = {
        "anthropic": "https://api.anthropic.com/v1",
        "vercel": "https://ai-gateway.vercel.sh/v1",
        "openai": "https://api.openai.com/v1",
        "openrouter": "https://openrouter.ai/api/v1",
        "deepseek": "https://api.deepseek.com/v1",
        "groq": "https://api.groq.com/openai/v1",
        "together": "https://api.together.xyz/v1",
    }

    @property
    def llm_api_base(self) -> str:
        expected = self.LLM_BASES.get(self.llm_provider.lower(), "")
        # No arbitrary URLs, redirects, localhost or silently substituted provider.
        if self.llm_base_url and self.llm_base_url.rstrip("/") != expected:
            return ""
        return expected

    def llm_status(self) -> dict:
        return {
            "configured": self.llm_enabled, "connection_verified": False,
            "provider": self.llm_provider, "model": self.llm_model,
            "auth_mode": self.llm_auth_mode,
            "max_input_bytes": self.llm_max_input_bytes,
            "max_output_tokens": self.llm_max_output_tokens,
            "max_requests_per_review": 1, "automatic_retries": 0,
            "billing_note": "Token limits bound each request, not account-wide spend. Set a provider-side budget.",
        }

    def integrations(self) -> list[dict]:
        return [
            {
                "key": "AGENT_REGISTRY_CONTRACT_ID",
                "enabled": bool(self.agent_registry_contract_id),
                "value": self.agent_registry_contract_id,
                "unlocks": "Soroban validation invocation preparation and event verification",
                "fallback": "report stays off-chain; no on-chain success is claimed",
            },
            {
                "key": "AUDIT_ESCROW_CONTRACT_ID",
                "enabled": self.audit_escrow_enabled,
                "value": "Soroban escrow" if self.audit_escrow_enabled else "",
                "unlocks": "preparation of the optional SAC-based audit escrow call",
                "fallback": "agent validation completes without payment",
            },
            {
                "key": "LLM_API_KEY",
                "enabled": self.llm_enabled,
                "value": self.llm_provider,
                "unlocks": "contextual second opinion on the heuristics",
                "fallback": "deterministic heuristic engine",
            },
            {
                "key": "(keyless)",
                "enabled": self.ofac_enabled,
                "value": "OFAC SDN",
                "unlocks": "local sanctions list check",
                "fallback": "the check does not run and the report records a coverage gap",
            },
            {
                "key": "SCREENING_API_KEY",
                "enabled": self.screening_enabled,
                "value": self.screening_provider if self.screening_enabled else "",
                "unlocks": "address risk screening with a supported provider",
                "fallback": "risk result is unknown; no clean-address claim is made",
            },
            {
                "key": "PINATA_JWT",
                "enabled": self.ipfs_enabled,
                "value": "",
                "unlocks": "pinning the report to IPFS",
                "fallback": "local content-addressed store",
            },
            {
                "key": "SEP10/SEP45 endpoints",
                "enabled": bool(self.sep10_web_auth_endpoint or self.sep45_web_auth_endpoint),
                "value": "web auth",
                "unlocks": "web-session ownership for G/M and C accounts",
                "fallback": "signed challenge for G-accounts; C-accounts are not accepted",
            },
        ]

    def network_summary(self) -> dict:
        net = self.network_or_none
        return {
            "key": self.stellar_network,
            "name": net.name if net else "invalid",
            "passphrase": self.network_passphrase,
            "rpc_url": self.rpc_url,
            "horizon_url": self.horizon_url,
            "is_testnet": self.is_testnet,
            "explorer": self.explorer,
            "external_signing_required": self.external_signing_required,
        }

    @property
    def data_path(self) -> Path:
        path = Path(self.data_dir)
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path, 0o700)
        except OSError:
            # On read-only or container file systems the actual write fails closed too;
            # the health import must not crash just because chmod is unsupported.
            pass
        return path

    @property
    def event_database_path(self) -> Path:
        return Path(self.event_database)

    @property
    def deployment_manifest_path(self) -> Path:
        return Path(self.deployment_manifest)

    @property
    def ingest_root_path(self) -> Path:
        if self.ingest_root:
            return Path(self.ingest_root).expanduser().resolve()
        return Path(__file__).resolve().parents[2]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
