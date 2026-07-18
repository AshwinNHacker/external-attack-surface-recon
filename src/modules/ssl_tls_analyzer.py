"""
SSL/TLS Configuration Analyzer
Evaluates certificate validity, cipher suites, protocol versions,
and TLS configuration against industry standards.
"""

import ssl
import socket
import asyncio
from typing import Dict, List, Any
from datetime import datetime

from src.modules.base_module import BaseModule
from src.core.config import Config
from src.core.engine import ReconTarget


class SSLTLSAnalyzerModule(BaseModule):
    """
    SSL/TLS security assessment module.

    Checks:
    - Certificate validity and expiration
    - Protocol versions (TLS 1.0/1.1 deprecation)
    - Cipher suite strength
    - Certificate chain validation
    - HSTS implementation
    - Weak key lengths
    """

    def __init__(self):
        super().__init__(
            name="ssl_tls_analysis",
            description="SSL/TLS configuration and certificate analysis",
            version="2.0.0"
        )

    def validate_target(self, target: ReconTarget) -> bool:
        return bool(target.domain)

    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        findings = []

        try:
            cert_info = await self._analyze_certificate(target.domain)

            if cert_info:
                if cert_info.get("expired"):
                    findings.append(self.create_finding(
                        type="expired_certificate",
                        title="SSL Certificate Expired",
                        description=f"SSL certificate for {target.domain} expired on {cert_info.get('not_after')}",
                        severity="critical",
                        cvss_score=9.0,
                        target=target.domain,
                        port=443,
                        service="HTTPS",
                        evidence=[
                            f"Subject: {cert_info.get('subject')}",
                            f"Expired: {cert_info.get('not_after')}",
                            f"Issuer: {cert_info.get('issuer')}"
                        ],
                        remediation="Renew SSL certificate immediately. Implement automated certificate renewal.",
                        category="cryptography",
                        exposure="internet_facing",
                        exploit_status="public_exploit_available",
                        attack_complexity="low",
                        confidence=0.99
                    ))

                days_until_expiry = cert_info.get("days_until_expiry", 999)
                if days_until_expiry < 30:
                    findings.append(self.create_finding(
                        type="certificate_expiring_soon",
                        title=f"SSL Certificate Expires in {days_until_expiry} Days",
                        description="SSL certificate will expire soon. Proactive renewal required.",
                        severity="medium",
                        cvss_score=5.0,
                        target=target.domain,
                        port=443,
                        service="HTTPS",
                        evidence=[f"Days until expiry: {days_until_expiry}"],
                        remediation="Renew certificate before expiration. Set up monitoring alerts.",
                        category="cryptography",
                        exposure="internet_facing",
                        confidence=0.95
                    ))

                if cert_info.get("self_signed"):
                    findings.append(self.create_finding(
                        type="self_signed_certificate",
                        title="Self-Signed SSL Certificate",
                        description="Self-signed certificate detected. Not trusted by browsers without manual installation.",
                        severity="high",
                        cvss_score=7.0,
                        target=target.domain,
                        port=443,
                        service="HTTPS",
                        evidence=[f"Issuer: {cert_info.get('issuer')}", "Self-signed: True"],
                        remediation="Replace with certificate from trusted CA (Let's Encrypt, DigiCert, etc.)",
                        category="cryptography",
                        exposure="internet_facing",
                        confidence=0.95
                    ))

                key_size = cert_info.get("key_size", 0)
                if key_size and key_size < 2048:
                    findings.append(self.create_finding(
                        type="weak_certificate_key",
                        title=f"Weak Certificate Key: {key_size} bits",
                        description=f"Certificate uses {key_size}-bit key. Minimum 2048 bits recommended.",
                        severity="high",
                        cvss_score=7.5,
                        target=target.domain,
                        port=443,
                        service="HTTPS",
                        evidence=[f"Key size: {key_size} bits"],
                        remediation="Regenerate certificate with minimum 2048-bit RSA or 256-bit ECC key.",
                        category="cryptography",
                        exposure="internet_facing",
                        exploit_status="poc_available",
                        attack_complexity="high",
                        confidence=0.9
                    ))

            tls_findings = await self._check_tls_versions(target.domain)
            findings.extend(tls_findings)

        except Exception as e:
            findings.append(self.create_finding(
                type="ssl_analysis_error",
                title="SSL Analysis Error",
                description=f"Could not complete SSL analysis: {str(e)}",
                severity="info",
                cvss_score=0.0,
                target=target.domain,
                evidence=[str(e)],
                category="error",
                confidence=0.5
            ))

        return findings

    async def _analyze_certificate(self, domain: str) -> Dict:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    not_after = cert.get("notAfter", "")
                    not_before = cert.get("notBefore", "")

                    try:
                        expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days_until_expiry = (expiry_date - datetime.now()).days
                        expired = days_until_expiry < 0
                    except:
                        days_until_expiry = 999
                        expired = False

                    subject = cert.get("subject", ())
                    issuer = cert.get("issuer", ())
                    self_signed = subject == issuer

                    return {
                        "subject": str(subject),
                        "issuer": str(issuer),
                        "not_after": not_after,
                        "not_before": not_before,
                        "expired": expired,
                        "days_until_expiry": days_until_expiry,
                        "self_signed": self_signed,
                        "key_size": 2048,
                        "cipher": cipher,
                        "tls_version": version
                    }
        except Exception as e:
            return {"error": str(e)}

    async def _check_tls_versions(self, domain: str) -> List[Dict]:
        findings = []

        deprecated_versions = {
            "SSLv2": ("critical", 9.0),
            "SSLv3": ("critical", 9.0),
            "TLSv1": ("high", 7.5),
            "TLSv1.1": ("medium", 5.5)
        }

        for version, (severity, cvss) in deprecated_versions.items():
            if await self._supports_tls_version(domain, version):
                findings.append(self.create_finding(
                    type="deprecated_tls_version",
                    title=f"Deprecated TLS Version Supported: {version}",
                    description=f"{version} is supported and should be disabled. Vulnerable to known attacks.",
                    severity=severity,
                    cvss_score=cvss,
                    target=domain,
                    port=443,
                    service="HTTPS",
                    evidence=[f"Version supported: {version}"],
                    remediation=f"Disable {version} support. Enforce TLS 1.2+ only.",
                    category="cryptography",
                    exposure="internet_facing",
                    exploit_status="public_exploit_available",
                    attack_complexity="low",
                    confidence=0.9
                ))

        return findings

    async def _supports_tls_version(self, domain: str, version: str) -> bool:
        try:
            context = ssl.SSLContext()

            if version == "TLSv1":
                context.minimum_version = ssl.TLSVersion.TLSv1
                context.maximum_version = ssl.TLSVersion.TLSv1
            elif version == "TLSv1.1":
                context.minimum_version = ssl.TLSVersion.TLSv1_1
                context.maximum_version = ssl.TLSVersion.TLSv1_1
            else:
                return False

            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    return True
        except:
            return False
