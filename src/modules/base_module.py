"""
Base module interface for all reconnaissance modules.
Defines the contract that every module must implement.
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Any

from src.core.config import Config
from src.core.engine import ReconTarget


class BaseModule(ABC):
    """
    Abstract base class for all reconnaissance modules.

    All modules must implement:
    - run(): Main execution logic
    - validate_target(): Target validation
    - get_metadata(): Module metadata
    """

    def __init__(self, name: str, description: str, version: str = "1.0.0"):
        self.name = name
        self.description = description
        self.version = version
        self.results: List[Dict] = []

    @abstractmethod
    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        """
        Execute the reconnaissance module.

        Args:
            target: ReconTarget object
            config: Configuration object

        Returns:
            List of finding dictionaries
        """
        pass

    @abstractmethod
    def validate_target(self, target: ReconTarget) -> bool:
        """Validate if target is suitable for this module."""
        pass

    def get_metadata(self) -> Dict[str, Any]:
        """Return module metadata."""
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "type": "passive"  # or "active"
        }

    def create_finding(self, **kwargs) -> Dict:
        """Helper to create standardized finding objects."""
        return {
            "type": kwargs.get("type", "unknown"),
            "title": kwargs.get("title", "Untitled Finding"),
            "description": kwargs.get("description", ""),
            "severity": kwargs.get("severity", "info"),
            "cvss_score": kwargs.get("cvss_score", 5.0),
            "target": kwargs.get("target", ""),
            "port": kwargs.get("port", 0),
            "service": kwargs.get("service", ""),
            "evidence": kwargs.get("evidence", []),
            "remediation": kwargs.get("remediation", ""),
            "references": kwargs.get("references", []),
            "exposure": kwargs.get("exposure", "internet_facing"),
            "exploit_status": kwargs.get("exploit_status", "unknown"),
            "attack_complexity": kwargs.get("attack_complexity", "high"),
            "data_sensitivity": kwargs.get("data_sensitivity", "low"),
            "category": kwargs.get("category", "reconnaissance"),
            "attack_vector": kwargs.get("attack_vector", "network"),
            "confidence": kwargs.get("confidence", 0.7),
            "timestamp": kwargs.get("timestamp", ""),
            **kwargs
        }
