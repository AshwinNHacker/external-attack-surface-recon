"""
Leaked Credentials Detector
Searches for exposed API keys, tokens, and credentials.
"""

import asyncio
import re
from typing import Dict, List, Any

from src.modules.base_module import BaseModule
from src.core.config import Config
from src.core.engine import ReconTarget


class LeakedCredentialsModule(BaseModule):
    """
    Credential exposure detection module.

    Detects:
    - API keys (AWS, Google, Azure, etc.)
    - Database connection strings
    - Private keys and certificates
    - OAuth tokens
    - Hardcoded passwords
    """

    def __init__(self):
        super().__init__(
            name="leaked_credentials",
            description="Detection of exposed credentials and secrets",
            version="2.0.0"
        )

        self.patterns = {
            "aws_access_key": r"AKIA[0-9A-Z]{16}",
            "aws_secret_key": r"[0-9a-zA-Z/+]{40}",
            "google_api_key": r"AIza[0-9A-Za-z_-]{35}",
            "github_token": r"ghp_[0-9a-zA-Z]{36}",
            "slack_token": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
            "private_key": r"-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----",
            "db_connection": r"(mongodb|mysql|postgres|redis)://[^\s"']+",
            "jwt_token": r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
            "api_key_generic": r"[Aa][Pp][Ii][-_]?[Kk][Ee][Yy][\s]*[=:][\s]*['"]?[a-zA-Z0-9_-]{20,}['"]?",
            "password_hardcoded": r"[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd][\s]*[=:][\s]*['"][^'"]{4,}['"]",
            "secret_hardcoded": r"[Ss][Ee][Cc][Rr][Ee][Tt][\s]*[=:][\s]*['"][^'"]{8,}['"]"
        }

    def validate_target(self, target: ReconTarget) -> bool:
        return bool(target.domain)

    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        findings = []

        config_findings = await self._check_public_configs(target)
        findings.extend(config_findings)

        repo_findings = await self._check_exposed_files(target)
        findings.extend(repo_findings)

        env_findings = await self._check_env_files(target)
        findings.extend(env_findings)

        return findings

    async def _check_public_configs(self, target: ReconTarget) -> List[Dict]:
        findings = []

        config_paths = [
            "/.env", "/.env.local", "/.env.production", "/.env.dev",
            "/config.php", "/config.json", "/config.yaml", "/config.yml",
            "/wp-config.php", "/configuration.php", "/settings.py",
            "/.git/config", "/.svn/entries", "/.hg/hgrc",
            "/api/config", "/admin/config", "/app/config"
        ]

        import aiohttp

        async def check_path(path: str):
            url = f"http://{target.domain}{path}"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10, allow_redirects=False) as response:
                        if response.status == 200:
                            content = await response.text()
                            creds_found = self._scan_for_credentials(content, url)

                            if creds_found:
                                for cred in creds_found:
                                    findings.append(self.create_finding(
                                        type="exposed_credentials",
                                        title=f"Exposed Credentials in {path}",
                                        description=f"Sensitive credentials found in publicly accessible {path}",
                                        severity="critical",
                                        cvss_score=9.5,
                                        target=url,
                                        evidence=[
                                            f"File: {path}",
                                            f"Credential type: {cred['type']}",
                                            f"Context: {cred['context'][:100]}..."
                                        ],
                                        remediation="Remove config files from public access. Use environment variables and secret management.",
                                        category="credential_exposure",
                                        data_sensitivity="critical",
                                        exposure="internet_facing",
                                        exploit_status="public_exploit_available",
                                        attack_complexity="low",
                                        confidence=0.95
                                    ))
                            else:
                                findings.append(self.create_finding(
                                    type="exposed_config_file",
                                    title=f"Publicly Accessible Config File: {path}",
                                    description=f"Configuration file {path} is publicly accessible.",
                                    severity="high",
                                    cvss_score=7.0,
                                    target=url,
                                    evidence=[f"File accessible: {url}"],
                                    remediation="Restrict access to configuration files. Move outside web root.",
                                    category="information_disclosure",
                                    exposure="internet_facing",
                                    confidence=0.9
                                ))
            except Exception:
                pass

        tasks = [check_path(p) for p in config_paths]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    async def _check_exposed_files(self, target: ReconTarget) -> List[Dict]:
        findings = []

        exposed_paths = [
            "/.git/HEAD", "/.git/config", "/.git/index",
            "/.svn/wc.db", "/.hg/store/00manifest.i",
            "/.DS_Store", "/.idea/workspace.xml",
            "/docker-compose.yml", "/Dockerfile",
            "/package.json", "/requirements.txt",
            "/composer.json", "/Gemfile"
        ]

        import aiohttp

        async def check_file(path: str):
            url = f"http://{target.domain}{path}"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10, allow_redirects=False) as response:
                        if response.status == 200:
                            findings.append(self.create_finding(
                                type="exposed_source_file",
                                title=f"Exposed Source File: {path}",
                                description=f"Source control or build file {path} is publicly accessible.",
                                severity="medium",
                                cvss_score=5.5,
                                target=url,
                                evidence=[f"File accessible: {url}"],
                                remediation="Remove source control files from production. Use .gitignore and deployment best practices.",
                                category="information_disclosure",
                                exposure="internet_facing",
                                confidence=0.85
                            ))
            except Exception:
                pass

        tasks = [check_file(p) for p in exposed_paths]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    async def _check_env_files(self, target: ReconTarget) -> List[Dict]:
        findings = []

        env_paths = ["/.env", "/.env.local", "/.env.development", "/.env.production", "/.env.staging", "/env.js"]

        import aiohttp

        async def check_env(path: str):
            url = f"http://{target.domain}{path}"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10, allow_redirects=False) as response:
                        if response.status == 200:
                            content = await response.text()
                            env_vars = re.findall(r'^[A-Z_]+=.+$', content, re.MULTILINE)

                            if env_vars:
                                sensitive_vars = [v for v in env_vars if any(
                                    k in v.lower() for k in ['key', 'secret', 'password', 'token', 'auth']
                                )]

                                severity = "critical" if sensitive_vars else "high"
                                cvss = 9.0 if sensitive_vars else 7.0

                                findings.append(self.create_finding(
                                    type="exposed_environment",
                                    title=f"Exposed Environment File: {path}",
                                    description=f"Environment file with {len(env_vars)} variables exposed. {len(sensitive_vars)} appear sensitive.",
                                    severity=severity,
                                    cvss_score=cvss,
                                    target=url,
                                    evidence=[
                                        f"File: {path}",
                                        f"Total variables: {len(env_vars)}",
                                        f"Sensitive variables: {len(sensitive_vars)}"
                                    ],
                                    remediation="Move environment files outside web root. Use server-side environment injection.",
                                    category="credential_exposure",
                                    data_sensitivity="critical" if sensitive_vars else "high",
                                    exposure="internet_facing",
                                    exploit_status="public_exploit_available",
                                    attack_complexity="low",
                                    confidence=0.95
                                ))
            except Exception:
                pass

        tasks = [check_env(p) for p in env_paths]
        await asyncio.gather(*tasks, return_exceptions=True)
        return findings

    def _scan_for_credentials(self, content: str, source: str) -> List[Dict]:
        findings = []

        for cred_type, pattern in self.patterns.items():
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                matched_text = match.group(0)
                redacted = matched_text[:4] + "..." + matched_text[-4:] if len(matched_text) > 10 else "REDACTED"

                start = max(0, match.start() - 50)
                end = min(len(content), match.end() + 50)
                context = content[start:end]

                findings.append({
                    "type": cred_type,
                    "source": source,
                    "value": redacted,
                    "context": context
                })

        return findings
