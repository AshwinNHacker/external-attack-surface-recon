"""
Unit tests for risk scoring engine.
"""

import pytest
from src.core.risk_scorer import RiskScorer
from src.core.config import RiskMatrix


@pytest.fixture
def scorer():
    matrix = RiskMatrix()
    return RiskScorer(matrix)


def test_critical_risk(scorer):
    finding = {
        "cvss_score": 9.8,
        "exposure": "internet_facing",
        "exploit_status": "public_exploit_available",
        "attack_complexity": "low",
        "data_sensitivity": "critical"
    }

    target = type('obj', (object,), {'domain': 'test.com'})()
    result = scorer._calculate_risk(finding, target)

    assert result.risk_level == "CRITICAL"
    assert result.total_score >= 9.0


def test_low_risk(scorer):
    finding = {
        "cvss_score": 2.0,
        "exposure": "internal_network",
        "exploit_status": "unknown",
        "attack_complexity": "high"
    }

    target = type('obj', (object,), {'domain': 'test.com'})()
    result = scorer._calculate_risk(finding, target)

    assert result.risk_level == "LOW"
    assert result.total_score < 4.0
