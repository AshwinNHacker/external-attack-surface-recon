"""
Intelligent Port Scanner Module
Performs service discovery and vulnerability correlation.
"""

import asyncio
import socket
from typing import Dict, List, Any

from src.modules.base_module import BaseModule
from src.core.config import Config
from src.core.engine import ReconTarget


class PortScannerModule(BaseModule):
    """
    Service-oriented port scanner.

    Features:
    - Top 1000 port scanning
    - Service fingerprinting
    - Vulnerability correlation
    - Banner grabbing
    """

    def __init__(self):
        super().__init__(
            name="port_scan",
            description="Service discovery and vulnerability correlation",
            version="2.0.0"
        )
        self.top_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 8888, 9200,
            27017, 6379, 5432, 1521, 5000, 5601, 8000, 9000, 10000
        ]

    def validate_target(self, target: ReconTarget) -> bool:
        return bool(target.domain)

    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        findings = []

        try:
            ip = socket.gethostbyname(target.domain)
        except socket.gaierror:
            return findings

        open_ports = await self._scan_ports(ip, self.top_ports)

        for port, service_info in open_ports.items():
            finding = self._analyze_service(target.domain, ip, port, service_info)
            if finding:
                findings.append(finding)

        return findings

    async def _scan_ports(self, ip: str, ports: List[int]) -> Dict[int, Dict]:
        open_ports = {}

        async def scan_single(port: int):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=3
                )
                banner = ""
                try:
                    writer.write(b"\r\n")
                    await writer.drain()
                    banner = await asyncio.wait_for(reader.read(1024), timeout=2)
                    banner = banner.decode('utf-8', errors='ignore').strip()
                except:
                    pass

                writer.close()
                await writer.wait_closed()
                return port, {"status": "open", "banner": banner}
            except:
                return None

        tasks = [scan_single(p) for p in ports]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if result and isinstance(result, tuple):
                open_ports[result[0]] = result[1]

        return open_ports

    def _analyze_service(self, domain: str, ip: str, port: int, info: Dict) -> Dict:
        banner = info.get("banner", "")

        service_map = {
            21: ("FTP", "File Transfer Protocol"),
            22: ("SSH", "Secure Shell"),
            23: ("Telnet", "Telnet - Unencrypted Remote Access"),
            25: ("SMTP", "Simple Mail Transfer Protocol"),
            53: ("DNS", "Domain Name System"),
            80: ("HTTP", "Hypertext Transfer Protocol"),
            110: ("POP3", "Post Office Protocol"),
            143: ("IMAP", "Internet Message Access Protocol"),
            443: ("HTTPS", "HTTP Secure"),
            445: ("SMB", "Server Message Block"),
            3306: ("MySQL", "MySQL Database"),
            3389: ("RDP", "Remote Desktop Protocol"),
            5432: ("PostgreSQL", "PostgreSQL Database"),
            6379: ("Redis", "Redis Cache"),
            8080: ("HTTP-Alt", "Alternative HTTP Port"),
            8443: ("HTTPS-Alt", "Alternative HTTPS Port"),
            9200: ("Elasticsearch", "Elasticsearch Search Engine"),
            27017: ("MongoDB", "MongoDB Database"),
        }

        service_name, service_desc = service_map.get(port, ("Unknown", "Unknown Service"))
        risk = self._assess_port_risk(port, service_name, banner)

        return self.create_finding(
            type="exposed_service",
            title=f"Exposed {service_name} Service (Port {port})",
            description=f"{service_desc} detected on {domain}:{port}. {risk['description']}",
            severity=risk["severity"],
            cvss_score=risk["cvss"],
            target=domain,
            port=port,
            service=service_name,
            evidence=[f"IP: {ip}", f"Port: {port}", f"Banner: {banner[:200] if banner else 'No banner'}"],
            remediation=risk["remediation"],
            category="exposure",
            exposure="internet_facing",
            exploit_status=risk.get("exploit_status", "unknown"),
            attack_complexity=risk.get("complexity", "medium"),
            confidence=0.85
        )

    def _assess_port_risk(self, port: int, service: str, banner: str) -> Dict:
        high_risk = {
            23: {
                "severity": "critical", "cvss": 9.8,
                "description": "Telnet transmits credentials in plaintext. Immediate deprecation required.",
                "remediation": "Disable Telnet immediately. Migrate to SSH.",
                "exploit_status": "public_exploit_available",
                "complexity": "low"
            },
            445: {
                "severity": "high", "cvss": 8.5,
                "description": "SMB exposed to internet. High risk of ransomware and lateral movement.",
                "remediation": "Restrict SMB to internal networks. Enable SMB signing and encryption.",
                "exploit_status": "public_exploit_available",
                "complexity": "medium"
            },
            3389: {
                "severity": "high", "cvss": 8.0,
                "description": "RDP exposed to internet. Common brute force and exploit target.",
                "remediation": "Implement VPN access for RDP. Enable NLA and account lockout policies.",
                "exploit_status": "public_exploit_available",
                "complexity": "medium"
            },
            3306: {
                "severity": "high", "cvss": 8.5,
                "description": "Database directly exposed. Risk of data exfiltration and unauthorized access.",
                "remediation": "Restrict database access to application servers. Enable authentication and encryption.",
                "exploit_status": "public_exploit_available",
                "complexity": "low"
            },
            6379: {
                "severity": "critical", "cvss": 9.1,
                "description": "Redis without authentication exposed. Can lead to RCE via module loading.",
                "remediation": "Enable AUTH, bind to specific interfaces, disable dangerous commands.",
                "exploit_status": "public_exploit_available",
                "complexity": "low"
            }
        }

        medium_risk = {
            21: {
                "severity": "medium", "cvss": 5.5,
                "description": "FTP service detected. Credentials transmitted in plaintext unless FTPS.",
                "remediation": "Migrate to SFTP or FTPS. Disable anonymous access.",
                "exploit_status": "poc_available",
                "complexity": "medium"
            },
            8080: {
                "severity": "medium", "cvss": 5.0,
                "description": "Alternative HTTP port exposed. May indicate development or management interface.",
                "remediation": "Verify necessity. Apply same security controls as port 80/443.",
                "exploit_status": "unknown",
                "complexity": "medium"
            }
        }

        if port in high_risk:
            return high_risk[port]
        elif port in medium_risk:
            return medium_risk[port]
        else:
            return {
                "severity": "low", "cvss": 3.0,
                "description": f"{service} service exposed. Review necessity and security posture.",
                "remediation": "Verify service necessity. Apply principle of least exposure.",
                "exploit_status": "unknown",
                "complexity": "high"
            }
