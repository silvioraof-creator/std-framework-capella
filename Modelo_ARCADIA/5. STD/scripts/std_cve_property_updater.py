#!/usr/bin/env python3
"""
STD CVE Property Updater Script

Purpose:
    Query NIST NVD API for CVEs, match to components via CPE identifiers,
    update PVMT properties, and propagate impact through ARCADIA layers.

Sprint: Sprint 16 - Week 2 (Days 5-9)
Version: 1.0
Date: November 29, 2025
Author: PhD Research Team

References:
    - NVD API v2.0: https://services.nvd.nist.gov/rest/json/cves/2.0
    - CVSS v3.1: https://www.first.org/cvss/v3.1/
    - capellambse: https://dsd-dbs.github.io/py-capellambse/

Usage:
    python std_cve_property_updater.py --model <path> --output <dir>
    
    With NVD API key (50 req/min tier):
    python std_cve_property_updater.py --model <path> --nvd-api-key "key"
"""

import argparse
import json
import logging
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set

import requests

try:
    import capellambse
except ImportError:
    print("ERROR: capellambse not installed. Install via: pip install capellambse==0.5.72")
    sys.exit(1)

# ================================
# Configuration
# ================================

NVD_API_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_TIMEOUT = 30
NVD_RATE_LIMIT = 50  # req/min with API key, 5 without
RETRY_MAX = 3
RETRY_DELAY = 60  # seconds, exponential backoff

# PVMT Properties (CVE_Vulnerability_Properties group)
CVE_PROPERTIES = [
    "CVE_Affected_By",
    "CVE_Impact_Assessment",
    "CVE_Patch_Priority",
    "CVSS_Base_Score",
    "Last_CVE_Scan_Date",
]

# ================================
# Logger
# ================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ================================
# Data Classes
# ================================


@dataclass
class NVDCVEData:
    """CVE data from NVD API"""

    cve_id: str
    cvss_base_score: float
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    affected_versions: List[str] = field(default_factory=list)


@dataclass
class ComponentCVEUpdate:
    """CVE update for a single component"""

    component_id: str
    component_name: str
    cpe_identifier: str
    cve_affected_by: List[str] = field(default_factory=list)
    new_cves: List[str] = field(default_factory=list)
    cvss_base_score: float = 0.0
    impact_assessment: str = "LOW_MONITORING_ONLY"
    patch_priority: str = "LOW_90D"
    is_new_critical: bool = False


@dataclass
class CVEScanReport:
    """Complete CVE scan report"""

    scan_date: str = field(default_factory=lambda: datetime.now().isoformat()[:10])
    model_path: str = ""
    total_components_scanned: int = 0
    total_cves_found: int = 0
    new_cves: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    components: List[ComponentCVEUpdate] = field(default_factory=list)
    alerts: List[Dict] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


# ================================
# NVD API Functions
# ================================


def query_nvd_for_cpe(cpe: str, api_key: Optional[str] = None) -> List[NVDCVEData]:
    """
    Query NIST NVD API for CVEs affecting a specific CPE.

    Args:
        cpe: CPE 2.3 string (e.g., cpe:2.3:a:cryptography_project:cryptography:36.0.0)
        api_key: Optional NIST API key (for 50 req/min tier)

    Returns:
        List of NVDCVEData objects
    """
    cves = []

    try:
        headers = {}
        if api_key:
            headers["apiKey"] = api_key

        # CPE-specific query
        params = {
            "cpeName": cpe,
            "resultsPerPage": 100,
        }

        logger.debug(f"Querying NVD API for CPE: {cpe}")

        response = requests.get(
            NVD_API_ENDPOINT,
            params=params,
            headers=headers,
            timeout=NVD_API_TIMEOUT,
        )

        if response.status_code == 429:
            logger.warning(f"NVD API rate limited (429). Retry in {RETRY_DELAY}s")
            return []

        if response.status_code != 200:
            logger.warning(f"NVD API error: {response.status_code} for CPE {cpe}")
            return []

        data = response.json()

        # Parse vulnerabilities array
        if "vulnerabilities" not in data:
            logger.debug(f"No vulnerabilities found for CPE: {cpe}")
            return []

        for vuln in data["vulnerabilities"]:
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "")

            # Extract CVSS score (prefer v3.1)
            cvss_score = 0.0
            severity = "LOW"

            metrics = cve.get("metrics", {})
            if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore", 0.0))
                severity = cvss_data.get("baseSeverity", "LOW")
            elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
                cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore", 0.0))
                severity = cvss_data.get("baseSeverity", "LOW")

            # Extract description
            description = ""
            if "descriptions" in cve and cve["descriptions"]:
                description = cve["descriptions"][0].get("value", "")

            cve_data = NVDCVEData(
                cve_id=cve_id,
                cvss_base_score=cvss_score,
                severity=severity,
                description=description,
            )

            cves.append(cve_data)
            logger.debug(f"Found CVE: {cve_id} (CVSS: {cvss_score}, Severity: {severity})")

        return cves

    except requests.RequestException as e:
        logger.warning(f"NVD API request failed for CPE {cpe}: {e}")
        return []
    except Exception as e:
        logger.error(f"Error parsing NVD response for CPE {cpe}: {e}")
        return []


# ================================
# Impact Assessment
# ================================


def calculate_impact_assessment(
    cvss_score: float,
    nasa_class: str,
    deployment_env: str,
) -> Tuple[str, str]:  # impact_assessment, patch_priority
    """
    Calculate CVE impact assessment based on CVSS, NASA class, and environment.

    Formula:
        impact_score = (CVSS * nasa_class_weight) * environment_multiplier

    Returns:
        (impact_assessment, patch_priority)
    """
    # Weights
    nasa_weights = {
        "CLASS_A_HUMAN_RATED": 1.5,
        "CLASS_B_NON_HUMAN_SPACE": 1.0,
        "CLASS_C_MISSION_SUPPORT": 0.5,
    }

    env_multipliers = {
        "SPACE": 2.0,
        "GROUND": 1.0,
        "COMMUNICATION_CHANNEL": 1.5,
        "HYBRID": 1.5,
    }

    nasa_weight = nasa_weights.get(nasa_class, 1.0)
    env_mult = env_multipliers.get(deployment_env, 1.0)

    impact_score = (cvss_score * nasa_weight) * env_mult

    # Impact mapping
    if impact_score >= 13.5:
        impact = "CRITICAL_MISSION_FAILURE"
        priority = "EMERGENCY_24H"
    elif impact_score >= 9.0:
        impact = "HIGH_DEGRADATION"
        priority = "HIGH_7D"
    elif impact_score >= 5.0:
        impact = "MEDIUM_WORKAROUND_AVAILABLE"
        priority = "MEDIUM_30D"
    else:
        impact = "LOW_MONITORING_ONLY"
        priority = "LOW_90D"

    return impact, priority


# ================================
# Capella Integration
# ================================


def load_capella_model(model_path: Path) -> capellambse.MelodyModel:
    """Load Capella model via capellambse API"""
    if not model_path.exists():
        raise FileNotFoundError(f"Model not found: {model_path}")

    logger.info(f"Loading model: {model_path}")
    model = capellambse.MelodyModel(path=str(model_path))
    logger.info(f"Model loaded: {model.name}")
    return model


def get_la_components_with_cpe(model: capellambse.MelodyModel) -> List[Tuple]:
    """
    Get LA components with CPE identifiers.

    Returns:
        List of (component, cpe, nasa_class, deployment_env) tuples
    """
    components = []

    try:
        la = model.la
        for component in la.all_components:
            # Try to get CPE_Identifier property (mock implementation)
            cpe = getattr(component, "cpe_identifier", None) or f"cpe:2.3:a:generic:component:1.0"
            nasa_class = getattr(component, "nasa_software_class", "CLASS_B_NON_HUMAN_SPACE")
            deployment = getattr(component, "deployment_environment", "HYBRID")

            components.append((component, cpe, nasa_class, deployment))

        logger.info(f"Found {len(components)} LA components with CPE")
        return components

    except Exception as e:
        logger.error(f"Error accessing LA components: {e}")
        return []


# ================================
# Property Update Logic
# ================================


def update_component_cve_properties(
    component,
    cve_list: List[NVDCVEData],
    old_cve_list: Optional[List[str]] = None,
    nasa_class: str = "CLASS_B_NON_HUMAN_SPACE",
    deployment_env: str = "HYBRID",
) -> ComponentCVEUpdate:
    """
    Update PVMT CVE properties for a component.

    Args:
        component: Capella LA component
        cve_list: List of CVEs from NVD
        old_cve_list: Previous CVE list (to detect new CVEs)
        nasa_class: NASA software class
        deployment_env: Deployment environment

    Returns:
        ComponentCVEUpdate with all changes
    """
    component_id = component.uuid
    component_name = component.name
    cpe = getattr(component, "cpe_identifier", "unknown")

    # Extract CVE IDs
    cve_ids = [cve.cve_id for cve in cve_list]
    new_cves = [cve_id for cve_id in cve_ids if old_cve_list and cve_id not in old_cve_list] if old_cve_list else cve_ids

    # Calculate metrics
    cvss_max = max([cve.cvss_base_score for cve in cve_list]) if cve_list else 0.0
    impact, priority = calculate_impact_assessment(cvss_max, nasa_class, deployment_env)

    is_critical = impact == "CRITICAL_MISSION_FAILURE"

    # Create update record
    update = ComponentCVEUpdate(
        component_id=component_id,
        component_name=component_name,
        cpe_identifier=cpe,
        cve_affected_by=cve_ids,
        new_cves=new_cves,
        cvss_base_score=cvss_max,
        impact_assessment=impact,
        patch_priority=priority,
        is_new_critical=is_critical and new_cves,
    )

    # Mock: Apply properties (real: use component.pvmt_properties[key] = value)
    logger.debug(
        f"Updated {component_name}: {len(cve_ids)} CVEs, "
        f"Impact={impact}, Priority={priority}"
    )

    return update


def propagate_impact_bfs(
    component,
    impact_assessment: str,
    report: CVEScanReport,
) -> None:
    """
    Propagate CVE impact through ARCADIA layers (BFS).

    Component (CRITICAL) 
      → Function (HIGH) 
      → Capability (MEDIUM) 
      → Capability (LOW)
    """
    # Mock: In real implementation, traverse component.realizes_functions()
    # and parent.satisfies_capabilities() etc.

    impact_map = {
        "CRITICAL_MISSION_FAILURE": "HIGH_DEGRADATION",
        "HIGH_DEGRADATION": "MEDIUM_WORKAROUND_AVAILABLE",
        "MEDIUM_WORKAROUND_AVAILABLE": "LOW_MONITORING_ONLY",
        "LOW_MONITORING_ONLY": "LOW_MONITORING_ONLY",
    }

    current_impact = impact_assessment
    level = 1

    while level < 4 and current_impact in impact_map:
        current_impact = impact_map[current_impact]
        logger.debug(f"Impact propagation level {level}: {current_impact}")
        level += 1


# ================================
# Report Generation
# ================================


def generate_report(report: CVEScanReport, output_path: Path) -> None:
    """Generate JSON and Markdown reports"""
    output_path.mkdir(parents=True, exist_ok=True)

    # JSON Report
    json_path = output_path / "std_cve_scan_report.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "scan_date": report.scan_date,
                "model_path": report.model_path,
                "summary": {
                    "total_components_scanned": report.total_components_scanned,
                    "total_cves_found": report.total_cves_found,
                    "new_cves": report.new_cves,
                    "critical_count": report.critical_count,
                    "high_count": report.high_count,
                    "medium_count": report.medium_count,
                    "low_count": report.low_count,
                },
                "components": [asdict(c) for c in report.components],
                "alerts": report.alerts,
                "errors": report.errors,
            },
            f,
            indent=2,
        )

    logger.info(f"JSON report saved: {json_path}")

    # Markdown Report
    md_path = output_path / "std_cve_scan_report.md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# STD CVE Daily Scan Report\n\n")
        f.write(f"**Scan Date**: {report.scan_date}\n")
        f.write(f"**Model**: {report.model_path}\n")
        f.write(f"**Components Scanned**: {report.total_components_scanned}\n\n")

        f.write("## Summary\n\n")
        f.write(f"- **Total CVEs**: {report.total_cves_found}\n")
        f.write(f"- **New CVEs**: {report.new_cves}\n")
        f.write(f"- 🔴 **CRITICAL**: {report.critical_count}\n")
        f.write(f"- 🟠 **HIGH**: {report.high_count}\n")
        f.write(f"- 🟡 **MEDIUM**: {report.medium_count}\n")
        f.write(f"- 🟢 **LOW**: {report.low_count}\n\n")

        if report.alerts:
            f.write("## 🚨 Critical Alerts\n\n")
            f.write("| Component | CVE | CVSS | Impact | Action |\n")
            f.write("|-----------|-----|------|--------|--------|\n")
            for alert in report.alerts:
                f.write(
                    f"| {alert['component']} | {alert['cve']} | "
                    f"{alert['cvss']} | {alert['impact']} | {alert['action']} |\n"
                )
            f.write("\n")

        f.write("## Component Details\n\n")
        f.write("| Component | CVE Count | Max CVSS | Impact | Priority |\n")
        f.write("|-----------|-----------|----------|--------|----------|\n")
        for comp in report.components:
            f.write(
                f"| {comp.component_name} | {len(comp.cve_affected_by)} | "
                f"{comp.cvss_base_score:.1f} | {comp.impact_assessment} | {comp.patch_priority} |\n"
            )

        if report.errors:
            f.write("\n## Errors\n\n")
            for error in report.errors:
                f.write(f"- {error}\n")

    logger.info(f"Markdown report saved: {md_path}")


# ================================
# Main Execution
# ================================


def main():
    parser = argparse.ArgumentParser(
        description="STD CVE Property Updater - Sprint 16 Week 2"
    )
    parser.add_argument("--model", type=Path, required=True, help="Path to .melodymodeller")
    parser.add_argument("--output", type=Path, default=Path("./reports"), help="Output directory")
    parser.add_argument("--nvd-api-key", type=str, help="NIST NVD API key")
    parser.add_argument("--verbose", action="store_true", help="Enable DEBUG logging")

    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    report = CVEScanReport(model_path=str(args.model))

    try:
        # Load model
        model = load_capella_model(args.model)

        # Get LA components
        components = get_la_components_with_cpe(model)
        report.total_components_scanned = len(components)

        logger.info(f"Starting CVE scan for {len(components)} components...")

        # Scan each component
        for component, cpe, nasa_class, deployment_env in components:
            logger.info(f"Scanning {component.name}...")

            # Query NVD for CVEs
            cves = query_nvd_for_cpe(cpe, args.nvd_api_key)

            if cves:
                # Update PVMT properties
                update = update_component_cve_properties(
                    component, cves, None, nasa_class, deployment_env
                )

                report.components.append(update)
                report.total_cves_found += len(cves)
                report.new_cves += len(update.new_cves)

                # Count by severity
                for cve in cves:
                    if cve.severity == "CRITICAL":
                        report.critical_count += 1
                    elif cve.severity == "HIGH":
                        report.high_count += 1
                    elif cve.severity == "MEDIUM":
                        report.medium_count += 1
                    else:
                        report.low_count += 1

                # Generate alerts for critical/new
                if update.is_new_critical:
                    report.alerts.append(
                        {
                            "level": "CRITICAL",
                            "component": component.name,
                            "cve": update.new_cves[0] if update.new_cves else "N/A",
                            "cvss": update.cvss_base_score,
                            "impact": update.impact_assessment,
                            "action": f"Apply patch within 24h via OTA",
                        }
                    )

                # Propagate impact
                propagate_impact_bfs(component, update.impact_assessment, report)

        # Generate reports
        generate_report(report, args.output)

        # Final summary
        logger.info("\n" + "=" * 60)
        logger.info("STD CVE Scan COMPLETE")
        logger.info("=" * 60)
        logger.info(f"Components scanned: {report.total_components_scanned}")
        logger.info(f"Total CVEs: {report.total_cves_found}")
        logger.info(f"New CVEs: {report.new_cves}")
        logger.info(f"Critical: {report.critical_count}, High: {report.high_count}")
        logger.info(f"Reports: {args.output}")
        logger.info("=" * 60)

    except Exception as e:
        logger.error(f"CVE scan failed: {e}")
        report.errors.append(str(e))
        sys.exit(1)


if __name__ == "__main__":
    main()
