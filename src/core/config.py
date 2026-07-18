"""
Configuration management for EASR.
Supports YAML/JSON configs with environment variable overrides.
"""

import os
import yaml
import json
from typing import Dict, Any, Optional
from dataclasses import dataclass, field


@dataclass
class RiskMatrix:
    """Risk scoring configuration."""
    cvss_weight: float = 0.4
    exposure_weight: float = 0.3
    exploitability_weight: float = 0.2
    business_impact_weight: float = 0.1

    critical_threshold: float = 9.0
    high_threshold: float = 7.0
    medium_threshold: float = 4.0


@dataclass
class ModuleConfig:
    """Module-specific configuration."""
    enabled: bool = True
    timeout: int = 300
    rate_limit: int = 10
    api_keys: Dict[str, str] = field(default_factory=dict)
    wordlists: Dict[str, str] = field(default_factory=dict)


class Config:
    """Centralized configuration manager."""

    def __init__(self, config_path: str = "config/default.yaml"):
        self.config_path = config_path
        self.raw_config = self._load_config()
        self.risk_matrix = self._parse_risk_matrix()
        self.modules = self._parse_module_configs()

    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from file."""
        if not os.path.exists(self.config_path):
            return self._default_config()

        with open(self.config_path, 'r') as f:
            if self.config_path.endswith('.yaml') or self.config_path.endswith('.yml'):
                return yaml.safe_load(f)
            return json.load(f)

    def _default_config(self) -> Dict[str, Any]:
        """Return default configuration."""
        return {
            "risk_matrix": {
                "cvss_weight": 0.4,
                "exposure_weight": 0.3,
                "exploitability_weight": 0.2,
                "business_impact_weight": 0.1
            },
            "modules": {
                "subdomain_enum": {"enabled": True, "timeout": 300},
                "port_scan": {"enabled": True, "timeout": 600},
                "cloud_storage": {"enabled": True, "timeout": 300},
                "leaked_credentials": {"enabled": True, "timeout": 300},
                "technology_fingerprint": {"enabled": True, "timeout": 300},
                "ssl_tls_analysis": {"enabled": True, "timeout": 120}
            }
        }

    def _parse_risk_matrix(self) -> RiskMatrix:
        """Parse risk matrix configuration."""
        rm = self.raw_config.get("risk_matrix", {})
        return RiskMatrix(**rm)

    def _parse_module_configs(self) -> Dict[str, ModuleConfig]:
        """Parse module configurations."""
        modules = {}
        for name, conf in self.raw_config.get("modules", {}).items():
            modules[name] = ModuleConfig(**conf)
        return modules

    def get_module_config(self, name: str) -> Optional[ModuleConfig]:
        """Get configuration for specific module."""
        return self.modules.get(name)

    def get(self, key: str, default: Any = None) -> Any:
        """Get arbitrary configuration value."""
        return self.raw_config.get(key, default)
