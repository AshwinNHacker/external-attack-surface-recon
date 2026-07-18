"""
Advanced Risk Scoring Engine
Combines CVSS, exposure analysis, exploitability, and business impact
into a unified risk score with intelligent prioritization.
"""

import math
from typing import Dict, List, Any
from dataclasses import dataclass

from src.core.config import RiskMatrix


@dataclass
class RiskScore:
    """Structured risk score with components."""
    total_score: float
    cvss_component: float
    exposure_component: float
    exploitability_component: float
    business_impact_component: float
    risk_level: str
    confidence: float
    justification: str


class RiskScorer:
    """
    Enterprise-grade risk scoring engine.

    Scoring methodology:
    - CVSS Base Score (40%): Standard vulnerability severity
    - Exposure Analysis (30%): Internet-facing, data sensitivity, blast radius
    - Exploitability (20%): Public exploits, ease of exploitation
    - Business Impact (10%): Revenue impact, compliance, reputation
    """

    # Exposure scoring matrix
    EXPOSURE_SCORES = {
        "internet_facing": 10.0,
        "internal_network": 6.0,
        "restricted": 3.0,
        "air_gapped": 1.0
    }

    # Exploitability scoring
    EXPLOITABILITY_SCORES = {
        "public_exploit_available": 10.0,
        "poc_available": 7.0,
        "theoretical": 4.0,
        "unknown": 2.0
    }

    def __init__(self, risk_matrix: RiskMatrix):
        self.matrix = risk_matrix

    def score_findings(self, findings: List[Dict], target: Any) -> List[Dict]:
        """Score and prioritize all findings."""
        scored = []
        for finding in findings:
            risk = self._calculate_risk(finding, target)
            finding["risk_score"] = risk.total_score
            finding["risk_level"] = risk.risk_level
            finding["risk_confidence"] = risk.confidence
            finding["risk_justification"] = risk.justification
            finding["risk_components"] = {
                "cvss": risk.cvss_component,
                "exposure": risk.exposure_component,
                "exploitability": risk.exploitability_component,
                "business_impact": risk.business_impact_component
            }
            scored.append(finding)

        # Sort by risk score descending
        scored.sort(key=lambda x: x["risk_score"], reverse=True)
        return scored

    def _calculate_risk(self, finding: Dict, target: Any) -> RiskScore:
        """Calculate comprehensive risk score for a single finding."""

        # CVSS Component (0-10)
        cvss = finding.get("cvss_score", 5.0)
        cvss_component = min(cvss, 10.0) * self.matrix.cvss_weight

        # Exposure Component
        exposure_type = finding.get("exposure", "internet_facing")
        exposure_raw = self.EXPOSURE_SCORES.get(exposure_type, 5.0)

        # Adjust for data sensitivity
        sensitivity = finding.get("data_sensitivity", "low")
        sensitivity_multiplier = {"critical": 1.5, "high": 1.2, "medium": 1.0, "low": 0.8}
        exposure_raw *= sensitivity_multiplier.get(sensitivity, 1.0)
        exposure_component = min(exposure_raw, 10.0) * self.matrix.exposure_weight

        # Exploitability Component
        exploit_status = finding.get("exploit_status", "unknown")
        exploit_raw = self.EXPLOITABILITY_SCORES.get(exploit_status, 2.0)

        # Adjust for attack complexity
        complexity = finding.get("attack_complexity", "high")
        complexity_multiplier = {"low": 1.0, "medium": 0.8, "high": 0.5}
        exploit_raw *= complexity_multiplier.get(complexity, 0.8)
        exploitability_component = min(exploit_raw, 10.0) * self.matrix.exploitability_weight

        # Business Impact Component
        business_raw = self._calculate_business_impact(finding, target)
        business_component = business_raw * self.matrix.business_impact_weight

        # Calculate total score
        total = cvss_component + exposure_component + exploitability_component + business_component
        total = min(total, 10.0)

        # Determine risk level
        risk_level = self._get_risk_level(total)

        # Calculate confidence based on data quality
        confidence = self._calculate_confidence(finding)

        # Generate justification
        justification = self._generate_justification(
            finding, cvss, exposure_type, exploit_status, total
        )

        return RiskScore(
            total_score=round(total, 2),
            cvss_component=round(cvss_component, 2),
            exposure_component=round(exposure_component, 2),
            exploitability_component=round(exploitability_component, 2),
            business_impact_component=round(business_component, 2),
            risk_level=risk_level,
            confidence=round(confidence, 2),
            justification=justification
        )

    def _calculate_business_impact(self, finding: Dict, target: Any) -> float:
        """Calculate business impact score."""
        base = 5.0

        # Revenue impact
        if finding.get("affects_revenue", False):
            base += 2.0

        # Compliance impact
        compliance_frameworks = finding.get("compliance_frameworks", [])
        if any(f in ["PCI-DSS", "HIPAA", "SOX"] for f in compliance_frameworks):
            base += 2.0
        elif compliance_frameworks:
            base += 1.0

        # Reputation impact
        if finding.get("public_exposure", False):
            base += 1.0

        return min(base, 10.0)

    def _get_risk_level(self, score: float) -> str:
        """Map score to risk level."""
        if score >= self.matrix.critical_threshold:
            return "CRITICAL"
        elif score >= self.matrix.high_threshold:
            return "HIGH"
        elif score >= self.matrix.medium_threshold:
            return "MEDIUM"
        return "LOW"

    def _calculate_confidence(self, finding: Dict) -> float:
        """Calculate confidence score based on evidence quality."""
        confidence = 0.5  # Base confidence

        # Evidence quality
        evidence = finding.get("evidence", [])
        if len(evidence) > 2:
            confidence += 0.2
        if finding.get("screenshot") or finding.get("proof_of_concept"):
            confidence += 0.15
        if finding.get("verified", False):
            confidence += 0.15

        return min(confidence, 1.0)

    def _generate_justification(self, finding: Dict, cvss: float, 
                               exposure: str, exploit: str, total: float) -> str:
        """Generate human-readable risk justification."""
        parts = []

        if cvss >= 7.0:
            parts.append(f"High CVSS score ({cvss})")

        if exposure == "internet_facing":
            parts.append("Directly exposed to internet")

        if exploit == "public_exploit_available":
            parts.append("Public exploit available")
        elif exploit == "poc_available":
            parts.append("Proof of concept exists")

        if finding.get("data_sensitivity") == "critical":
            parts.append("Accesses critical data")

        if not parts:
            parts.append("Standard risk assessment applied")

        return f"Risk score {total}: " + "; ".join(parts)
