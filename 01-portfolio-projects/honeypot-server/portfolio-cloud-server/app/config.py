"""Environment-driven application configuration and feature toggles."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Core app & surface hardening
    app_name: str = Field(default="portfolio-cloud-server")
    enable_docs: bool = Field(default=False)
    sandbox_dir: str = Field(default="sandbox_files")

    # Independent feature router toggles
    enable_files_router: bool = Field(default=True)
    enable_auth_router: bool = Field(default=True)
    enable_probes_router: bool = Field(default=True)

    # Network & trusted proxy IP resolution
    trusted_proxies: str = Field(default="")

    # Defense-in-depth limits
    max_body_bytes: int = Field(default=16_384, ge=256, le=10_485_760)
    rate_limit_requests: int = Field(default=60, ge=1, le=100_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=86_400)
    rate_limit_max_tracked_ips: int = Field(default=10_000, ge=10, le=1_000_000)

    # Files router configuration
    files_mode: Literal["canary", "strict"] = Field(default="canary")
    files_listing_enabled: bool = Field(default=True)
    files_sensitive_names: str = Field(
        default="config_backup.yml,staff_directory.csv"
    )
    files_api_key: str = Field(default="")

    # Auth router configuration (pure monitoring; no demo credentials)
    auth_mode: Literal["lockout", "honeypot"] = Field(default="lockout")
    auth_brute_force_threshold: int = Field(default=5, ge=1, le=10_000)
    auth_brute_force_window_seconds: int = Field(default=300, ge=1, le=86_400)
    auth_lockout_seconds: int = Field(default=300, ge=1, le=86_400)

    # Probe & scan burst detection
    scan_404_threshold: int = Field(default=10, ge=1, le=10_000)
    scan_404_window_seconds: int = Field(default=60, ge=1, le=86_400)

    # SIEM JSONL logging
    log_to_stdout: bool = Field(default=True)
    log_file_path: str = Field(default="")
    log_file_max_bytes: int = Field(default=10_485_760, ge=1024)
    log_file_backup_count: int = Field(default=5, ge=0, le=100)

    @field_validator("trusted_proxies")
    @classmethod
    def _validate_trusted_proxies(cls, value: str) -> str:
        for entry in (item.strip() for item in value.split(",") if item.strip()):
            ipaddress.ip_network(entry, strict=False)
        return value

    @property
    def trusted_proxy_networks(self) -> tuple[IPNetwork, ...]:
        """Parsed list of trusted proxy CIDR networks."""
        networks: list[IPNetwork] = []
        for entry in (
            item.strip() for item in self.trusted_proxies.split(",") if item.strip()
        ):
            networks.append(ipaddress.ip_network(entry, strict=False))
        return tuple(networks)

    @property
    def sensitive_file_set(self) -> frozenset[str]:
        """Lowercased set of decoy filenames classified as sensitive."""
        return frozenset(
            item.strip().lower()
            for item in self.files_sensitive_names.split(",")
            if item.strip()
        )

    @property
    def sandbox_path(self) -> Path:
        """Resolved absolute path to the synthetic sandbox directory."""
        return Path(self.sandbox_dir).resolve()
