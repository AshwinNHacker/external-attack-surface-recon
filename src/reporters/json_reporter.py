"""
JSON Reporter
Outputs machine-readable JSON for SIEM integration and automation.
"""

import json
from typing import Dict, Any


class JSONReporter:
    """Generate JSON format reports."""

    def __init__(self, indent: int = 2):
        self.indent = indent

    def generate(self, report: Dict[str, Any], output_path: str) -> str:
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=self.indent, default=str)
        return output_path

    def to_string(self, report: Dict[str, Any]) -> str:
        return json.dumps(report, indent=self.indent, default=str)
