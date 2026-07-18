"""
Cloud Storage Misconfiguration Detector
Identifies publicly accessible S3 buckets, Azure blobs, and GCP storage.
"""

import asyncio
import aiohttp
from typing import Dict, List, Any

from src.modules.base_module import BaseModule
from src.core.config import Config
from src.core.engine import ReconTarget


class CloudStorageModule(BaseModule):
    """
    Cloud storage security assessment module.

    Checks:
    - S3 bucket enumeration and permission analysis
    - Azure Blob storage misconfigurations
    - GCP Cloud Storage exposure
    - Public write/list permissions
    - Sensitive file patterns
    """

    def __init__(self):
        super().__init__(
            name="cloud_storage",
            description="Cloud storage misconfiguration and exposure detection",
            version="2.0.0"
        )

    def validate_target(self, target: ReconTarget) -> bool:
        return bool(target.domain)

    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        findings = []
        bucket_names = self._generate_bucket_names(target.domain)

        s3_findings = await self._check_s3_buckets(bucket_names, target)
        findings.extend(s3_findings)

        azure_findings = await self._check_azure_blobs(bucket_names, target)
        findings.extend(azure_findings)

        gcp_findings = await self._check_gcp_storage(bucket_names, target)
        findings.extend(gcp_findings)

        return findings

    def _generate_bucket_names(self, domain: str) -> List[str]:
        base = domain.replace(".", "-").replace("_", "-")
        variations = [
            base, f"{base}-assets", f"{base}-data", f"{base}-uploads",
            f"{base}-backup", f"{base}-dev", f"{base}-staging", f"{base}-prod",
            f"{base}-public", f"{base}-private", f"{base}-media", f"{base}-files",
            domain.replace(".", ""), domain.split(".")[0],
        ]
        return list(set(variations))

    async def _check_s3_buckets(self, names: List[str], target: ReconTarget) -> List[Dict]:
        findings = []

        async def check_bucket(name: str):
            urls = [f"https://{name}.s3.amazonaws.com", f"https://s3.amazonaws.com/{name}"]

            for url in urls:
                try:
                    async with aiohttp.ClientSession() as session:
                        async with session.get(url, timeout=10) as response:
                            if response.status == 200:
                                content = await response.text()

                                if "ListBucketResult" in content:
                                    sensitive = self._check_sensitive_files(content)
                                    severity = "critical" if sensitive else "high"
                                    cvss = 9.0 if sensitive else 7.5

                                    findings.append(self.create_finding(
                                        type="s3_bucket_exposed",
                                        title=f"Publicly Accessible S3 Bucket: {name}",
                                        description=f"S3 bucket '{name}' allows public listing.",
                                        severity=severity,
                                        cvss_score=cvss,
                                        target=url,
                                        evidence=[f"Bucket URL: {url}", f"Sensitive files: {len(sensitive) > 0}"],
                                        remediation="Remove public ListBucket permission. Implement bucket policies.",
                                        category="cloud_misconfiguration",
                                        exposure="internet_facing",
                                        data_sensitivity="critical" if sensitive else "high",
                                        exploit_status="public_exploit_available",
                                        attack_complexity="low",
                                        confidence=0.95
                                    ))

                                    if sensitive:
                                        for file in sensitive[:5]:
                                            findings.append(self.create_finding(
                                                type="s3_sensitive_file",
                                                title=f"Sensitive File in S3: {file}",
                                                description=f"Potentially sensitive file exposed in public S3 bucket: {file}",
                                                severity="critical",
                                                cvss_score=9.5,
                                                target=f"{url}/{file}",
                                                evidence=[f"File: {file}"],
                                                remediation="Remove sensitive files from public buckets.",
                                                category="data_exposure",
                                                data_sensitivity="critical",
                                                confidence=0.9
                                            ))
                                    return True
                except Exception:
                    continue
            return False

        tasks = [check_bucket(name) for name in names[:15]]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    async def _check_azure_blobs(self, names: List[str], target: ReconTarget) -> List[Dict]:
        findings = []

        async def check_blob(name: str):
            url = f"https://{name}.blob.core.windows.net"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10) as response:
                        if response.status == 200:
                            findings.append(self.create_finding(
                                type="azure_blob_exposed",
                                title=f"Publicly Accessible Azure Blob: {name}",
                                description=f"Azure Blob storage '{name}' allows public access.",
                                severity="high",
                                cvss_score=7.5,
                                target=url,
                                evidence=[f"Blob URL: {url}", "Public access enabled"],
                                remediation="Disable public access. Use SAS tokens with expiration.",
                                category="cloud_misconfiguration",
                                exposure="internet_facing",
                                confidence=0.9
                            ))
            except Exception:
                pass

        tasks = [check_blob(name) for name in names[:10]]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    async def _check_gcp_storage(self, names: List[str], target: ReconTarget) -> List[Dict]:
        findings = []

        async def check_gcp(name: str):
            url = f"https://storage.googleapis.com/{name}"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10) as response:
                        if response.status == 200:
                            findings.append(self.create_finding(
                                type="gcp_storage_exposed",
                                title=f"Publicly Accessible GCP Storage: {name}",
                                description=f"GCP Cloud Storage bucket '{name}' is publicly accessible.",
                                severity="high",
                                cvss_score=7.5,
                                target=url,
                                evidence=[f"Bucket URL: {url}"],
                                remediation="Set bucket to private. Use IAM conditions for access control.",
                                category="cloud_misconfiguration",
                                exposure="internet_facing",
                                confidence=0.9
                            ))
            except Exception:
                pass

        tasks = [check_gcp(name) for name in names[:10]]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    def _check_sensitive_files(self, content: str) -> List[str]:
        sensitive_patterns = [
            ".env", "config", "password", "secret", "key", "token",
            "backup", "dump", "sql", "credentials", "aws",
            ".pem", ".p12", ".pfx", ".key", ".crt",
            "id_rsa", "id_dsa", "id_ecdsa",
            "production", "prod", "live"
        ]
        found = []
        for pattern in sensitive_patterns:
            if pattern.lower() in content.lower():
                found.append(pattern)
        return found
