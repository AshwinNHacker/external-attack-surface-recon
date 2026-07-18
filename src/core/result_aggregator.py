"""
Result Aggregation and Deduplication Engine
Intelligently merges findings from multiple modules,
eliminates duplicates, and enriches data.
"""

import hashlib
from typing import Dict, List, Any, Set
from dataclasses import dataclass


@dataclass
class FindingKey:
    """Unique key for deduplication."""
    finding_type: str
    target: str
    service: str
    port: int

    def __hash__(self):
        return hash((self.finding_type, self.target, self.service, self.port))


class ResultAggregator:
    """
    Intelligent result aggregation with deduplication.

    Features:
    - Fuzzy deduplication using finding fingerprints
    - Cross-module correlation
    - Evidence consolidation
    - Confidence boosting for corroborated findings
    """

    def __init__(self):
        self.seen_findings: Set[str] = set()
        self.finding_map: Dict[str, Dict] = {}

    def merge(self, results: List[Any]) -> List[Dict]:
        """Merge and deduplicate findings from all modules."""
        all_findings = []

        for result in results:
            if hasattr(result, 'findings'):
                for finding in result.findings:
                    enriched = self._enrich_finding(finding, result.module)
                    all_findings.append(enriched)

        # Deduplicate
        deduplicated = self._deduplicate(all_findings)

        # Correlate cross-module findings
        correlated = self._correlate_findings(deduplicated)

        return correlated

    def _enrich_finding(self, finding: Dict, module: str) -> Dict:
        """Enrich finding with module metadata."""
        finding["source_module"] = module
        finding["detection_timestamp"] = finding.get("timestamp")

        # Generate fingerprint for deduplication
        fingerprint = self._generate_fingerprint(finding)
        finding["fingerprint"] = fingerprint

        return finding

    def _generate_fingerprint(self, finding: Dict) -> str:
        """Generate unique fingerprint for deduplication."""
        key_parts = [
            finding.get("type", "unknown"),
            finding.get("target", ""),
            finding.get("service", ""),
            str(finding.get("port", 0)),
            finding.get("title", "")
        ]
        key_string = "|".join(key_parts)
        return hashlib.sha256(key_string.encode()).hexdigest()[:16]

    def _deduplicate(self, findings: List[Dict]) -> List[Dict]:
        """Remove duplicate findings."""
        unique = {}

        for finding in findings:
            fp = finding.get("fingerprint", "")
            if fp in unique:
                # Merge evidence and boost confidence
                existing = unique[fp]
                existing["evidence"] = list(set(
                    existing.get("evidence", []) + finding.get("evidence", [])
                ))
                existing["source_modules"] = list(set(
                    existing.get("source_modules", [existing.get("source_module", "")]) + 
                    [finding.get("source_module", "")]
                ))
                existing["confidence"] = min(
                    existing.get("confidence", 0.5) + 0.1, 1.0
                )
            else:
                finding["source_modules"] = [finding.get("source_module", "")]
                unique[fp] = finding

        return list(unique.values())

    def _correlate_findings(self, findings: List[Dict]) -> List[Dict]:
        """Correlate findings across modules for enhanced context."""
        # Group by target
        by_target = {}
        for f in findings:
            target = f.get("target", "unknown")
            if target not in by_target:
                by_target[target] = []
            by_target[target].append(f)

        # Enhance with cross-module context
        for target, target_findings in by_target.items():
            # Identify attack chains
            self._identify_attack_chains(target_findings)

            # Flag high-value targets
            self._flag_high_value_targets(target_findings)

        return findings

    def _identify_attack_chains(self, findings: List[Dict]) -> None:
        """Identify potential attack chains from correlated findings."""
        # Example: Subdomain takeover + exposed admin panel
        has_subdomain_takeover = any(
            f.get("type") == "subdomain_takeover" for f in findings
        )
        has_exposed_admin = any(
            f.get("type") == "exposed_admin_panel" for f in findings
        )

        if has_subdomain_takeover and has_exposed_admin:
            for f in findings:
                if f.get("type") == "subdomain_takeover":
                    f["attack_chain"] = "Potential subdomain takeover leading to admin panel access"
                    f["chained_risk"] = "CRITICAL"

    def _flag_high_value_targets(self, findings: List[Dict]) -> None:
        """Flag targets with multiple high-severity findings."""
        high_sev = [f for f in findings if f.get("severity") in ["critical", "high"]]
        if len(high_sev) >= 3:
            for f in findings:
                f["high_value_target"] = True
                f["target_priority"] = "P1"
