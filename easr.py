#!/usr/bin/env python3
"""
EASR - External Attack Surface Reconnaissance
Main CLI entry point.

Usage:
    python easr.py --target example.com --output ./reports
    python easr.py --target example.com --modules subdomain_enum,port_scan
    python easr.py --target example.com --format html,json
"""

import argparse
import asyncio
import sys
import os
from pathlib import Path

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from src.core.engine import ReconEngine, ReconTarget
from src.modules.subdomain_enum import SubdomainEnumModule
from src.modules.port_scanner import PortScannerModule
from src.modules.cloud_storage import CloudStorageModule
from src.modules.leaked_credentials import LeakedCredentialsModule
from src.modules.technology_fingerprint import TechnologyFingerprintModule
from src.modules.ssl_tls_analyzer import SSLTLSAnalyzerModule
from src.reporters.json_reporter import JSONReporter
from src.reporters.html_reporter import HTMLReporter
from src.reporters.pdf_reporter import PDFReporter


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description='EASR - External Attack Surface Reconnaissance',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --target example.com
  %(prog)s --target example.com --format html,json
  %(prog)s --target example.com --modules subdomain_enum,cloud_storage
  %(prog)s --target example.com --output ./reports --format all
        """
    )

    parser.add_argument(
        '-t', '--target',
        required=True,
        help='Target domain to assess'
    )

    parser.add_argument(
        '-o', '--output',
        default='./reports',
        help='Output directory for reports (default: ./reports)'
    )

    parser.add_argument(
        '-f', '--format',
        default='html,json',
        help='Output formats: html, json, pdf, all (default: html,json)'
    )

    parser.add_argument(
        '-m', '--modules',
        default='all',
        help='Comma-separated modules to run (default: all)'
    )

    parser.add_argument(
        '--scope',
        default='external',
        choices=['external', 'internal', 'cloud'],
        help='Assessment scope (default: external)'
    )

    parser.add_argument(
        '--config',
        default='config/default.yaml',
        help='Path to configuration file'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )

    return parser.parse_args()


async def main():
    """Main execution function."""
    args = parse_args()

    print("""
    ===============================================================
              EASR - External Attack Surface Reconnaissance
                   Enterprise Security Intelligence
    ===============================================================
    """)

    # Create output directory
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Initialize engine
    engine = ReconEngine(config_path=args.config)

    # Register all modules
    modules = {
        'subdomain_enum': SubdomainEnumModule(),
        'port_scan': PortScannerModule(),
        'cloud_storage': CloudStorageModule(),
        'leaked_credentials': LeakedCredentialsModule(),
        'technology_fingerprint': TechnologyFingerprintModule(),
        'ssl_tls_analysis': SSLTLSAnalyzerModule(),
    }

    # Determine which modules to run
    if args.modules == 'all':
        selected_modules = list(modules.keys())
    else:
        selected_modules = [m.strip() for m in args.modules.split(',')]

    # Register selected modules
    for name in selected_modules:
        if name in modules:
            engine.register_module(name, modules[name])
            print(f"  [OK] Registered module: {name}")
        else:
            print(f"  [ERR] Unknown module: {name}")

    # Create target
    target = ReconTarget(
        domain=args.target,
        scope=args.scope
    )

    print(f"
  Target: {args.target}")
    print(f"  Scope: {args.scope}")
    print(f"  Modules: {', '.join(selected_modules)}")
    print(f"  Output: {output_dir.absolute()}")
    print("
" + "="*60)

    # Run pipeline
    try:
        report = await engine.run_pipeline(target, modules=selected_modules)

        # Generate reports
        formats = [f.strip() for f in args.format.split(',')]

        if 'all' in formats:
            formats = ['html', 'json', 'pdf']

        generated_files = []

        if 'json' in formats:
            reporter = JSONReporter()
            path = output_dir / f"easr_report_{args.target}_{str(report['metadata']['timestamp'])[:10]}.json"
            reporter.generate(report, str(path))
            generated_files.append(path)
            print(f"
  [OK] JSON report: {path}")

        if 'html' in formats:
            reporter = HTMLReporter()
            path = output_dir / f"easr_report_{args.target}_{str(report['metadata']['timestamp'])[:10]}.html"
            reporter.generate(report, str(path))
            generated_files.append(path)
            print(f"  [OK] HTML report: {path}")

        if 'pdf' in formats:
            try:
                reporter = PDFReporter()
                path = output_dir / f"easr_report_{args.target}_{str(report['metadata']['timestamp'])[:10]}.pdf"
                reporter.generate(report, str(path))
                generated_files.append(path)
                print(f"  [OK] PDF report: {path}")
            except ImportError as e:
                print(f"  [SKIP] PDF report: {e}")

        # Print summary
        print("
" + "="*60)
        print(f"
  ASSESSMENT COMPLETE")
        print(f"  Overall Risk: {report['executive_summary']['overall_risk_rating']}")
        fs = report['executive_summary']['findings_summary']
        print(f"  Findings: {fs['critical']} Critical | {fs['high']} High | {fs['medium']} Medium | {fs['low']} Low")
        print(f"
  Generated {len(generated_files)} report(s)")

        return 0

    except KeyboardInterrupt:
        print("

  [WARN] Assessment interrupted by user")
        return 130
    except Exception as e:
        print(f"
  [ERR] Assessment failed: {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == '__main__':
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
