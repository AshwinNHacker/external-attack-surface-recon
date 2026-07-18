"""
Unit tests for EASR core engine.
"""

import pytest
import asyncio
from src.core.engine import ReconEngine, ReconTarget
from src.core.config import Config


class MockModule:
    """Mock reconnaissance module for testing."""

    def __init__(self, findings=None):
        self.findings = findings or []

    async def run(self, target, config):
        return self.findings


@pytest.fixture
def engine():
    return ReconEngine()


@pytest.fixture
def target():
    return ReconTarget(domain="example.com")


def test_engine_initialization(engine):
    assert engine.modules == {}
    assert engine.results == []


def test_module_registration(engine):
    mock = MockModule()
    engine.register_module("test", mock)
    assert "test" in engine.modules


@pytest.mark.asyncio
async def test_pipeline_execution(engine, target):
    mock = MockModule([
        {
            "type": "test_finding",
            "title": "Test Finding",
            "severity": "high",
            "cvss_score": 7.5,
            "target": "example.com",
            "evidence": ["test evidence"],
            "category": "test"
        }
    ])

    engine.register_module("test", mock)
    report = await engine.run_pipeline(target, modules=["test"])

    assert report["metadata"]["target"] == "example.com"
    assert len(report["prioritized_findings"]) > 0
    assert report["executive_summary"]["overall_risk_rating"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@pytest.mark.asyncio
async def test_empty_pipeline(engine, target):
    engine.register_module("empty", MockModule([]))
    report = await engine.run_pipeline(target, modules=["empty"])

    assert report["prioritized_findings"] == []
    assert report["executive_summary"]["findings_summary"]["total"] == 0
