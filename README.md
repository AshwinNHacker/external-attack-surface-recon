# EASR - External Attack Surface Reconnaissance

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

> **Enterprise-grade automated reconnaissance pipeline that outputs prioritized risk intelligence instead of raw data dumps.**

## What is EASR?

EASR is a pre-engagement reconnaissance tool designed for professional penetration testing teams and enterprise security operations. Unlike traditional recon tools that produce overwhelming data dumps, EASR applies intelligent risk scoring, cross-module correlation, and business context to deliver **actionable, prioritized findings** that security leaders can act on immediately.

## Key Features

| Feature | Description |
|---------|-------------|
| **Multi-Vector Reconnaissance** | Subdomains, exposed services, cloud storage, leaked credentials, technology fingerprinting, SSL/TLS analysis |
| **Intelligent Risk Scoring** | CVSS + exposure + exploitability + business impact = unified 0-10 risk score |
| **Cross-Module Correlation** | Detects attack chains (e.g., subdomain takeover -> exposed admin panel) |
| **Executive Dashboard** | Interactive HTML report with filtering, risk visualization, and remediation timeline |
| **Async Architecture** | High-performance concurrent module execution |
| **Modular Design** | Easy to extend with custom reconnaissance modules |

## Quick Start

```bash
# Clone repository
git clone https://github.com/YOUR_USERNAME/external-attack-surface-recon.git
cd external-attack-surface-recon

# Install dependencies
pip install -r requirements.txt

# Run assessment
python easr.py --target example.com

# Generate specific formats
python easr.py --target example.com --format html,json,pdf

# Run specific modules
python easr.py --target example.com --modules subdomain_enum,cloud_storage
```

## Modules

| Module | Technique | Output |
|--------|-----------|--------|
| `subdomain_enum` | Certificate Transparency, DNS brute force, permutations | Discovered subdomains with risk classification |
| `port_scan` | Service discovery, banner grabbing, vulnerability correlation | Exposed services with CVSS-mapped risk |
| `cloud_storage` | S3/Azure/GCP bucket enumeration, permission analysis | Misconfigured cloud storage with data sensitivity |
| `leaked_credentials` | Pattern matching, config file exposure, env file detection | Exposed secrets with redacted evidence |
| `technology_fingerprint` | Header analysis, body signatures, endpoint probing | Technology stack with missing security headers |
| `ssl_tls_analysis` | Certificate validation, protocol version check, key strength | Cryptographic configuration issues |

## Risk Scoring Methodology

```
Risk Score = (CVSS x 0.4) + (Exposure x 0.3) + (Exploitability x 0.2) + (Business Impact x 0.1)

CRITICAL: 9.0 - 10.0  -> Immediate action required (24-48h)
HIGH:     7.0 - 8.9    -> Address within 1-2 weeks
MEDIUM:   4.0 - 6.9    -> Include in next sprint
LOW:      0.0 - 3.9    -> Track and review quarterly
```

## Architecture

```
+-----------------+     +------------------+     +-----------------+
|   CLI / API     |---->|  Recon Engine    |---->|  Risk Scorer    |
|   (easr.py)     |     |  (Async Orchestr)|     |  (CVSS + Context)|
+-----------------+     +------------------+     +-----------------+
                               |
        +----------------------+----------------------+
        |                      |                      |
        v                      v                      v
   +---------+          +---------+           +---------+
   |Subdomain|          |  Cloud  |           |  Leaked |
   |  Enum   |          | Storage |           |  Creds  |
   +---------+          +---------+           +---------+
        |                      |                      |
        +----------------------+----------------------+
                               |
                               v
                        +-------------+
                        |  Aggregator |
                        |(Deduplicate |
                        |  & Correlate)|
                        +-------------+
                               |
                               v
                  +------------------------+
                  |   Report Generators    |
                  |  HTML / JSON / PDF     |
                  +------------------------+
```

## Responsible Disclosure

EASR is designed for **authorized security assessments only**. Always ensure you have written permission before scanning any target. The tool includes:
- Passive reconnaissance by default
- Rate limiting to avoid service disruption
- No active exploitation capabilities

## Contributing

We welcome contributions! Please see [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for guidelines.

## License

MIT License - see [LICENSE](LICENSE) for details.

---

**Built for security professionals, by security professionals.**
