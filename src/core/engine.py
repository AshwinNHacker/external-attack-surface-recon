"""
EASR Core Engine
Orchestrates all reconnaissance modules, manages async execution,
and compiles prioritized risk intelligence.
"""

import asyncio
import logging
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
import json

from src.core.config import Config
from src.core.risk_scorer import RiskScorer
from src.core.result_aggregator import ResultAggregator
from src.utils.logger import setup_logger


@dataclass
class ReconTarget:
    """Represents a reconnaissance target."""
    domain: str
    scope: str = "external"  # external, internal, cloud
    exclusions: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass  
class ReconResult:
    """Unified result structure for all modules."""
    module: str
    target: str
    findings: List[Dict[str, Any]]
    timestamp: datetime
    duration: float
    status: str = "completed"
    error: Optional[str] = None


class ReconEngine:
    """
    Main orchestration engine for EASR pipeline.

    Features:
    - Async module execution for performance
    - Intelligent result aggregation and deduplication
    - Risk-based prioritization using CVSS + business context
    - Modular plugin architecture
    - Configurable scope and exclusions
    """

    def __init__(self, config_path: str = "config/default.yaml"):
        self.config = Config(config_path)
        self.logger = setup_logger("EASR.Engine")
        self.risk_scorer = RiskScorer(self.config.risk_matrix)
        self.aggregator = ResultAggregator()
        self.modules: Dict[str, Any] = {}
        self.results: List[ReconResult] = []

    def register_module(self, name: str, module: Any) -> None:
        """Register a reconnaissance module."""
        self.modules[name] = module
        self.logger.info(f"Module registered: {name}")

    async def execute_module(self, name: str, target: ReconTarget) -> ReconResult:
        """Execute a single module asynchronously."""
        if name not in self.modules:
            raise ValueError(f"Module {name} not registered")

        module = self.modules[name]
        start_time = datetime.now()

        try:
            self.logger.info(f"Executing {name} against {target.domain}")
            findings = await module.run(target, self.config)

            duration = (datetime.now() - start_time).total_seconds()

            result = ReconResult(
                module=name,
                target=target.domain,
                findings=findings,
                timestamp=datetime.now(),
                duration=duration
            )

            self.logger.info(f"{name} completed: {len(findings)} findings in {duration:.2f}s")
            return result

        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"{name} failed: {str(e)}")
            return ReconResult(
                module=name,
                target=target.domain,
                findings=[],
                timestamp=datetime.now(),
                duration=duration,
                status="failed",
                error=str(e)
            )

    async def run_pipeline(self, target: ReconTarget, 
                          modules: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Execute full reconnaissance pipeline.

        Args:
            target: ReconTarget object
            modules: Specific modules to run (None = all registered)

        Returns:
            Prioritized risk report as dictionary
        """
        self.logger.info(f"Starting reconnaissance pipeline for {target.domain}")
        start_time = datetime.now()

        # Determine modules to execute
        to_run = modules or list(self.modules.keys())

        # Execute all modules concurrently
        tasks = [self.execute_module(m, target) for m in to_run]
        self.results = await asyncio.gather(*tasks, return_exceptions=True)

        # Filter out exceptions
        self.results = [r for r in self.results if isinstance(r, ReconResult)]

        # Aggregate and deduplicate findings
        aggregated = self.aggregator.merge(self.results)

        # Score and prioritize risks
        prioritized = self.risk_scorer.score_findings(aggregated, target)

        # Generate final report
        report = {
            "metadata": {
                "target": target.domain,
                "scope": target.scope,
                "timestamp": datetime.now().isoformat(),
                "duration": (datetime.now() - start_time).total_seconds(),
                "modules_executed": to_run,
                "total_findings": len(prioritized),
            },
            "executive_summary": self._generate_executive_summary(prioritized),
            "risk_breakdown": self._generate_risk_breakdown(prioritized),
            "prioritized_findings": prioritized,
            "module_results": [
                {
                    "module": r.module,
                    "status": r.status,
                    "findings_count": len(r.findings),
                    "duration": r.duration,
                    "error": r.error
                }
                for r in self.results
            ],
            "recommendations": self._generate_recommendations(prioritized)
        }

        self.logger.info(f"Pipeline completed in {report['metadata']['duration']:.2f}s")
        return report

    def _generate_executive_summary(self, findings: List[Dict]) -> Dict:
        """Generate executive summary for C-level stakeholders."""
        critical = len([f for f in findings if f.get("risk_level") == "CRITICAL"])
        high = len([f for f in findings if f.get("risk_level") == "HIGH"])
        medium = len([f for f in findings if f.get("risk_level") == "MEDIUM"])
        low = len([f for f in findings if f.get("risk_level") == "LOW"])

        overall_risk = "CRITICAL" if critical > 0 else "HIGH" if high > 0 else "MEDIUM" if medium > 0 else "LOW"

        return {
            "overall_risk_rating": overall_risk,
            "findings_summary": {
                "critical": critical,
                "high": high,
                "medium": medium,
                "low": low,
                "total": len(findings)
            },
            "key_concerns": self._extract_key_concerns(findings),
            "immediate_actions": self._extract_immediate_actions(findings)
        }

    def _generate_risk_breakdown(self, findings: List[Dict]) -> Dict:
        """Categorize risks by type and impact."""
        categories = {}
        for f in findings:
            cat = f.get("category", "unknown")
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(f)

        return {
            "by_category": {k: len(v) for k, v in categories.items()},
            "by_attack_vector": self._categorize_by_vector(findings),
            "by_exposure": self._categorize_by_exposure(findings)
        }

    def _extract_key_concerns(self, findings: List[Dict]) -> List[str]:
        """Extract top 5 critical concerns."""
        critical_high = [f for f in findings if f.get("risk_level") in ["CRITICAL", "HIGH"]]
        return [f["title"] for f in critical_high[:5]]

    def _extract_immediate_actions(self, findings: List[Dict]) -> List[str]:
        """Suggest immediate remediation actions."""
        actions = []
        for f in findings:
            if f.get("risk_level") == "CRITICAL":
                actions.append(f"Immediately address: {f['title']} - {f.get('remediation', 'Review and patch')}")
        return actions[:5]

    def _categorize_by_vector(self, findings: List[Dict]) -> Dict:
        """Group by attack vector."""
        vectors = {}
        for f in findings:
            v = f.get("attack_vector", "unknown")
            vectors[v] = vectors.get(v, 0) + 1
        return vectors

    def _categorize_by_exposure(self, findings: List[Dict]) -> Dict:
        """Group by exposure type."""
        exposure = {}
        for f in findings:
            e = f.get("exposure", "unknown")
            exposure[e] = exposure.get(e, 0) + 1
        return exposure

    def _generate_recommendations(self, findings: List[Dict]) -> List[Dict]:
        """Generate prioritized recommendations."""
        recommendations = []
        for f in findings:
            if f.get("risk_level") in ["CRITICAL", "HIGH"]:
                recommendations.append({
                    "priority": f.get("risk_level"),
                    "finding": f["title"],
                    "action": f.get("remediation", "Investigate and remediate"),
                    "timeline": "24-48 hours" if f.get("risk_level") == "CRITICAL" else "1-2 weeks"
                })
        return recommendations[:10]
