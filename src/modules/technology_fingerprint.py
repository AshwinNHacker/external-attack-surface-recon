"""
Technology Fingerprinting Module
Identifies web technologies, frameworks, and libraries with known vulnerabilities.
"""

import asyncio
import aiohttp
from typing import Dict, List, Any

from src.modules.base_module import BaseModule
from src.core.config import Config
from src.core.engine import ReconTarget


class TechnologyFingerprintModule(BaseModule):
    """
    Technology stack identification and vulnerability correlation.

    Identifies:
    - Web servers and versions
    - Frameworks (React, Angular, Django, etc.)
    - CMS platforms (WordPress, Drupal, etc.)
    - JavaScript libraries with known CVEs
    - Server technologies
    """

    def __init__(self):
        super().__init__(
            name="technology_fingerprint",
            description="Technology stack identification and vulnerability mapping",
            version="2.0.0"
        )

        self.signatures = {
            "WordPress": {
                "headers": ["X-Powered-By: PHP", "wp-content"],
                "paths": ["/wp-admin", "/wp-includes", "/wp-content"],
                "cve_base": "wordpress"
            },
            "Apache": {
                "headers": ["Server: Apache"],
                "paths": [],
                "cve_base": "apache_http_server"
            },
            "Nginx": {
                "headers": ["Server: nginx"],
                "paths": [],
                "cve_base": "nginx"
            },
            "jQuery": {
                "headers": [],
                "paths": ["/jquery", "/js/jquery"],
                "cve_base": "jquery"
            },
            "React": {
                "headers": [],
                "paths": ["/react", "/static/js"],
                "cve_base": "react"
            },
            "Drupal": {
                "headers": ["X-Generator: Drupal"],
                "paths": ["/sites/default", "/core"],
                "cve_base": "drupal"
            },
            "Spring Boot": {
                "headers": ["X-Application-Context"],
                "paths": ["/actuator", "/health", "/env"],
                "cve_base": "spring_framework"
            }
        }

    def validate_target(self, target: ReconTarget) -> bool:
        return bool(target.domain)

    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        findings = []

        headers, body = await self._fetch_page(target.domain)

        if not headers:
            return findings

        header_findings = self._analyze_headers(target.domain, headers)
        findings.extend(header_findings)

        body_findings = self._analyze_body(target.domain, body)
        findings.extend(body_findings)

        endpoint_findings = await self._check_exposed_endpoints(target)
        findings.extend(endpoint_findings)

        security_header_findings = self._check_security_headers(target.domain, headers)
        findings.extend(security_header_findings)

        return findings

    async def _fetch_page(self, domain: str) -> tuple:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"https://{domain}", timeout=15, ssl=False) as response:
                    headers = dict(response.headers)
                    body = await response.text()
                    return headers, body
        except Exception:
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(f"http://{domain}", timeout=15) as response:
                        headers = dict(response.headers)
                        body = await response.text()
                        return headers, body
            except Exception:
                return {}, ""

    def _analyze_headers(self, domain: str, headers: Dict) -> List[Dict]:
        findings = []

        server = headers.get("Server", "")
        if server:
            findings.append(self.create_finding(
                type="server_header_disclosure",
                title=f"Server Header Discloses Technology: {server}",
                description=f"Server header reveals underlying technology: {server}.",
                severity="low",
                cvss_score=3.0,
                target=domain,
                evidence=[f"Server: {server}"],
                remediation="Remove or obfuscate Server header.",
                category="information_disclosure",
                exposure="internet_facing",
                confidence=0.95
            ))

        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            findings.append(self.create_finding(
                type="powered_by_disclosure",
                title=f"X-Powered-By Header Discloses: {powered_by}",
                description="X-Powered-By header reveals backend technology stack.",
                severity="low",
                cvss_score=3.0,
                target=domain,
                evidence=[f"X-Powered-By: {powered_by}"],
                remediation="Remove X-Powered-By header from server configuration.",
                category="information_disclosure",
                exposure="internet_facing",
                confidence=0.95
            ))

        return findings

    def _analyze_body(self, domain: str, body: str) -> List[Dict]:
        findings = []

        for tech, sig in self.signatures.items():
            detected = False
            evidence = []

            for path in sig["paths"]:
                if path in body:
                    detected = True
                    evidence.append(f"Path signature: {path}")

            if detected:
                findings.append(self.create_finding(
                    type="technology_detected",
                    title=f"{tech} Detected",
                    description=f"{tech} framework/platform detected in application.",
                    severity="info",
                    cvss_score=0.0,
                    target=domain,
                    evidence=evidence,
                    remediation="Keep all frameworks updated. Monitor security advisories.",
                    category="reconnaissance",
                    exposure="internet_facing",
                    confidence=0.8
                ))

        return findings

    async def _check_exposed_endpoints(self, target: ReconTarget) -> List[Dict]:
        findings = []

        sensitive_endpoints = [
            ("/actuator/health", "Spring Boot Actuator"),
            ("/actuator/env", "Spring Boot Environment"),
            ("/actuator/mappings", "Spring Boot Mappings"),
            ("/api/docs", "API Documentation"),
            ("/swagger-ui.html", "Swagger UI"),
            ("/graphql", "GraphQL Endpoint"),
            ("/admin", "Admin Panel"),
            ("/phpmyadmin", "phpMyAdmin"),
            ("/server-status", "Apache Status"),
            ("/debug", "Debug Endpoint"),
        ]

        async def check_endpoint(path: str, name: str):
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(f"http://{target.domain}{path}", timeout=10, allow_redirects=False) as response:
                        if response.status == 200:
                            severity = "high" if "actuator" in path or "admin" in path else "medium"
                            cvss = 7.5 if severity == "high" else 5.0

                            findings.append(self.create_finding(
                                type="exposed_endpoint",
                                title=f"Exposed {name}: {path}",
                                description=f"Sensitive endpoint {path} is publicly accessible.",
                                severity=severity,
                                cvss_score=cvss,
                                target=f"{target.domain}{path}",
                                evidence=[f"Endpoint: {path}", f"Status: {response.status}"],
                                remediation=f"Restrict access to {path}. Implement authentication and authorization.",
                                category="exposure",
                                exposure="internet_facing",
                                exploit_status="poc_available",
                                attack_complexity="low",
                                confidence=0.85
                            ))
            except Exception:
                pass

        tasks = [check_endpoint(p, n) for p, n in sensitive_endpoints]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    def _check_security_headers(self, domain: str, headers: Dict) -> List[Dict]:
        findings = []

        required_headers = {
            "Strict-Transport-Security": {
                "description": "Enforces HTTPS connections",
                "severity": "medium", "cvss": 5.0
            },
            "Content-Security-Policy": {
                "description": "Prevents XSS and data injection attacks",
                "severity": "medium", "cvss": 5.5
            },
            "X-Frame-Options": {
                "description": "Prevents clickjacking attacks",
                "severity": "medium", "cvss": 5.0
            },
            "X-Content-Type-Options": {
                "description": "Prevents MIME type sniffing",
                "severity": "low", "cvss": 3.5
            },
            "Referrer-Policy": {
                "description": "Controls referrer information leakage",
                "severity": "low", "cvss": 3.0
            }
        }

        for header, info in required_headers.items():
            if header not in headers:
                findings.append(self.create_finding(
                    type="missing_security_header",
                    title=f"Missing Security Header: {header}",
                    description=f"{header} is not set. {info['description']}",
                    severity=info["severity"],
                    cvss_score=info["cvss"],
                    target=domain,
                    evidence=[f"Header not present: {header}"],
                    remediation=f"Add {header} to server response headers.",
                    category="configuration",
                    exposure="internet_facing",
                    confidence=0.95
                ))

        return findings
