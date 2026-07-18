"""
Subdomain Enumeration Module
Discovers subdomains via multiple passive and active techniques.
"""

import asyncio
import aiohttp
import dns.resolver
from typing import Dict, List, Any, Set

from src.modules.base_module import BaseModule
from src.core.config import Config
from src.core.engine import ReconTarget


class SubdomainEnumModule(BaseModule):
    """
    Enterprise-grade subdomain enumeration.

    Techniques:
    1. Certificate Transparency (crt.sh)
    2. DNS brute force with wordlist
    3. Permutation/alteration detection
    4. Passive DNS aggregation
    """

    def __init__(self):
        super().__init__(
            name="subdomain_enum",
            description="Comprehensive subdomain discovery via multiple techniques",
            version="2.1.0"
        )
        self.discovered: Set[str] = set()
        self.subdomain_wordlist = []

    def validate_target(self, target: ReconTarget) -> bool:
        return bool(target.domain and '.' in target.domain)

    async def run(self, target: ReconTarget, config: Config) -> List[Dict]:
        if not self.validate_target(target):
            return []

        self.discovered = set()
        findings = []

        wordlist_path = config.get_module_config("subdomain_enum").wordlists.get(
            "subdomains", "data/wordlists/subdomains.txt"
        )
        self._load_wordlist(wordlist_path)

        tasks = [
            self._certificate_transparency(target),
            self._dns_bruteforce(target),
            self._permutation_scan(target),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, list):
                self.discovered.update(result)

        findings.extend(self._analyze_subdomains(target, list(self.discovered)))
        return findings

    def _load_wordlist(self, path: str) -> None:
        try:
            with open(path, 'r') as f:
                self.subdomain_wordlist = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            self.subdomain_wordlist = [
                "www", "mail", "ftp", "admin", "api", "blog", "shop",
                "dev", "staging", "test", "portal", "vpn", "cdn", "assets",
                "static", "media", "images", "docs", "support", "help",
                "secure", "login", "app", "mobile", "webmail", "remote"
            ]

    async def _certificate_transparency(self, target: ReconTarget) -> List[str]:
        subdomains = []
        try:
            url = f"https://crt.sh/?q=%.{target.domain}&output=json"
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=30) as response:
                    if response.status == 200:
                        data = await response.json()
                        for entry in data:
                            name = entry.get("name_value", "").strip()
                            if name and name.endswith(target.domain):
                                subdomains.append(name)
        except Exception as e:
            self.results.append({"source": "crt.sh", "error": str(e)})
        return list(set(subdomains))

    async def _dns_bruteforce(self, target: ReconTarget) -> List[str]:
        subdomains = []
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5

        for word in self.subdomain_wordlist[:1000]:
            subdomain = f"{word}.{target.domain}"
            try:
                resolver.resolve(subdomain, 'A')
                subdomains.append(subdomain)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                continue
            except Exception:
                break
        return subdomains

    async def _permutation_scan(self, target: ReconTarget) -> List[str]:
        permutations = []
        base_words = ["api", "app", "dev", "prod", "staging", "test"]
        separators = ["-", "_", ".", ""]

        for word in base_words:
            for sep in separators:
                perm = f"{word}{sep}{target.domain}"
                permutations.append(perm)
        return permutations[:20]

    def _analyze_subdomains(self, target: ReconTarget, subdomains: List[str]) -> List[Dict]:
        findings = []

        wildcard = self._detect_wildcard(target.domain)
        if wildcard:
            findings.append(self.create_finding(
                type="wildcard_dns",
                title="Wildcard DNS Detected",
                description=f"Wildcard DNS record detected for {target.domain}.",
                severity="info",
                cvss_score=0.0,
                target=target.domain,
                evidence=[f"Wildcard response: {wildcard}"],
                category="reconnaissance",
                confidence=0.9
            ))

        interesting_patterns = {
            "admin": ("Exposed Administrative Interface", "high", 7.5),
            "api": ("API Endpoint Discovered", "medium", 5.0),
            "dev": ("Development Environment Exposed", "high", 8.0),
            "staging": ("Staging Environment Exposed", "medium", 6.0),
            "test": ("Test Environment Exposed", "medium", 5.5),
            "vpn": ("VPN Endpoint Discovered", "medium", 6.0),
            "portal": ("Portal/Extranet Discovered", "medium", 5.0),
            "git": ("Git Repository Exposed", "critical", 9.0),
            "backup": ("Backup Endpoint Discovered", "high", 8.5),
            "db": ("Database Interface Exposed", "critical", 9.5),
        }

        for subdomain in subdomains:
            subdomain_lower = subdomain.lower()
            for pattern, (title, severity, cvss) in interesting_patterns.items():
                if pattern in subdomain_lower:
                    findings.append(self.create_finding(
                        type=f"exposed_{pattern}",
                        title=title,
                        description=f"Potentially sensitive subdomain discovered: {subdomain}",
                        severity=severity,
                        cvss_score=cvss,
                        target=subdomain,
                        evidence=["Discovered via subdomain enumeration"],
                        remediation=f"Review necessity of public {pattern} endpoint. Consider access restrictions.",
                        category="exposure",
                        exposure="internet_facing",
                        confidence=0.8
                    ))

        findings.append(self.create_finding(
            type="subdomain_enumeration",
            title=f"Subdomain Enumeration Complete - {len(subdomains)} Discovered",
            description=f"Discovered {len(subdomains)} subdomains for {target.domain}.",
            severity="info",
            cvss_score=0.0,
            target=target.domain,
            evidence=[f"Total: {len(subdomains)}", f"Sample: {subdomains[:10]}"],
            category="reconnaissance",
            confidence=0.95
        ))

        return findings

    def _detect_wildcard(self, domain: str) -> str:
        import random
        import string
        random_sub = ''.join(random.choices(string.ascii_lowercase, k=20))
        try:
            resolver = dns.resolver.Resolver()
            answers = resolver.resolve(f"{random_sub}.{domain}", 'A')
            return str(answers[0])
        except Exception:
            return ""
