#!/usr/bin/env python3
"""
STD CVE Impact Analyzer

Purpose:
    Propagates the impact of each CVE in the STD corpus from the Physical
    Component it affects up to the Operational Capabilities, following the
    ARCADIA traceability links stored in the Capella model.

Traversal (every hop is a relation read from the model; none is declared here):
    PhysicalComponent  --realizes-->    LogicalComponent        (PA -> LA)
    LogicalComponent   --allocates-->   LogicalFunction
    LogicalFunction    --realizes-->    SystemFunction          (LA -> SA)
    SystemFunction     --realizes-->    OperationalActivity     (SA -> OA)
    Each SystemFunction and OperationalActivity is annotated with the System /
    Operational Capabilities that involve it.

Impact:
    Technical impact = P07_CVE_Impact_Assessment of the component (CVSS x NASA
    class), or the CVSS severity when P07 is absent. It is carried unchanged
    along PA -> LA -> SA: the layers are views of the same system, and crossing
    one does not mitigate the vulnerability.
    Mission impact on an Operational Capability = technical impact lowered by
    the capability's Criticality (High: 0 steps, Medium: 1, Low: 2) - the same
    construction as P07 (technical severity x criticality of what is affected),
    one level up. A capability without Criticality is not lowered.

Corpus filter:
    An entry whose matched product the NVD lists only as a platform for that
    CVE (every cpeMatch of the product has vulnerable=false) is excluded before
    tracing, with the same predicate that fills P06 in the model
    (scripts/build/fix_std_thesis_alignment.platform_only). The report lists
    the excluded entries.

Sprint: Sprint 16 - Week 3
Version: 3.1 (2026-12-11) - platform-only entries excluded, as in P06.
    3.0 (2026-10-08) - v2.0 lowered the impact one step per layer crossed,
    so every capability ended at LOW_MONITORING_ONLY whatever the CVE (88/88
    chains on the 2026-07-19 corpus). v2.0 replaced a hard-coded mock graph
    (v1.0) by the model.

References:
    - ARCADIA Layer Traceability: OA -> SA -> LA -> PA
    - Graph traversal: Cormen et al. (2009)

Usage:
    python std_cve_impact_analyzer.py --model <.aird> --cve-report <corpus.json> --output <dir>
"""

import argparse
import json
import logging
import sys
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

try:
    import capellambse
except ImportError:
    print("ERROR: capellambse not installed. Install via: pip install capellambse")
    sys.exit(1)

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts" / "build"))
from fix_std_thesis_alignment import platform_only  # noqa: E402  (the P06 filter)

# ================================
# Configuration
# ================================

# One step lower on the impact scale, floored at LOW_MONITORING_ONLY
IMPACT_DEGRADATION_MAP = {
    "CRITICAL_MISSION_FAILURE": "HIGH_DEGRADATION",
    "HIGH_DEGRADATION": "MEDIUM_WORKAROUND_AVAILABLE",
    "MEDIUM_WORKAROUND_AVAILABLE": "LOW_MONITORING_ONLY",
    "LOW_MONITORING_ONLY": "LOW_MONITORING_ONLY",
}

IMPACT_ORDER = list(IMPACT_DEGRADATION_MAP)

# Steps the mission impact is lowered by, per Criticality of the Operational Capability reached
CRITICALITY_STEPS = {"High": 0, "Medium": 1, "Low": 2}

# Initial impact when the component carries no P07_CVE_Impact_Assessment in the model
SEVERITY_TO_IMPACT = {
    "CRITICAL": "CRITICAL_MISSION_FAILURE",
    "HIGH": "HIGH_DEGRADATION",
    "MEDIUM": "MEDIUM_WORKAROUND_AVAILABLE",
}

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
class Hop:
    """One model element on a traceability chain"""

    layer: str
    kind: str
    name: str
    uuid: str
    impact: str
    involved_in: List[str] = field(default_factory=list)


@dataclass
class TraceabilityChain:
    """Path from a CVE-affected Physical Component to the deepest element reached"""

    cve_id: str
    component_id: str
    severity: str
    impact_source: str
    hops: List[Hop] = field(default_factory=list)

    @property
    def operational_capabilities(self) -> List[str]:
        last = self.hops[-1]
        return last.involved_in if last.layer == "OA" else []


@dataclass
class ImpactAnalysisReport:
    """Impact analysis report"""

    scan_date: str = field(default_factory=lambda: datetime.now().isoformat()[:10])
    model_path: str = ""
    cve_report_path: str = ""
    cves_analyzed: int = 0
    traceability_chains: List[TraceabilityChain] = field(default_factory=list)
    unresolved: List[Dict[str, str]] = field(default_factory=list)
    excluded: List[Dict[str, str]] = field(default_factory=list)
    mission_impacts: Dict[str, str] = field(default_factory=dict)
    performance_metrics: Dict[str, float] = field(default_factory=dict)


# ================================
# Model Access
# ================================


def _property(element, prefix: str) -> Optional[str]:
    """Value of the first property whose name starts with prefix: PVMT groups first, direct values as fallback.

    The STD properties live in the PVMT groups. Until 2026-11-16 five PA elements also carried stale direct copies
    (CovertMessageEncoder: direct P06 "N/A" against 19 CVEs in the group), and the direct copy was read first; the
    copies were removed (fix_model_2026_11_16.py) and the group is read first so a stale copy cannot win again.
    """
    values = []
    for group in getattr(element, "property_value_groups", []):
        values.extend(group.property_values)
    values.extend(element.property_values)
    for pv in values:
        if pv.name.startswith(prefix):
            return pv.value
    return None


class ModelIndex:
    """Lookups the traversal needs, built once per model"""

    def __init__(self, model: capellambse.MelodyModel):
        self.components = {}
        for pc in model.search("PhysicalComponent"):
            component_id = _property(pc, "Component_ID")
            if component_id:
                self.components[component_id] = pc

        self.system_capabilities = defaultdict(list)
        for cap in model.search("Capability"):
            for function in cap.involved_functions:
                self.system_capabilities[function.uuid].append(cap.name)

        self.operational_capabilities = defaultdict(list)
        self.capability_criticality = {}
        for cap in model.search("OperationalCapability"):
            self.capability_criticality[cap.name] = _property(cap, "Criticality")
            for activity in cap.involved_activities:
                self.operational_capabilities[activity.uuid].append(cap.name)


# ================================
# Traceability Chain Functions
# ================================


def load_cve_report(cve_report_path: Path) -> Dict:
    """Load the STD CVE corpus (schema with a top-level 'cve_entries' list)"""
    with open(cve_report_path, "r", encoding="utf-8") as f:
        return json.load(f)


def degrade(impact: str) -> str:
    return IMPACT_DEGRADATION_MAP.get(impact, "LOW_MONITORING_ONLY")


def mission_impact(technical_impact: str, criticality: Optional[str]) -> str:
    """Technical impact lowered by the Criticality of the Operational Capability reached"""
    impact = technical_impact
    for _ in range(CRITICALITY_STEPS.get(criticality, 0)):
        impact = degrade(impact)
    return impact


def trace_component(pc, initial_impact: str, index: ModelIndex) -> List[List[Hop]]:
    """
    Enumerate every path PC -> LC -> LF -> SF -> OA readable in the model.

    A path ends at the deepest element that has no further link, so a gap in
    the model shows up as a shorter chain rather than being skipped.
    """
    # The technical impact is carried unchanged; only the mission impact on a capability is graded.
    impact = initial_impact
    root = Hop("PA", "PhysicalComponent", pc.name, pc.uuid, impact)
    paths = []

    logical_components = list(pc.realized_components)
    if not logical_components:
        return [[root]]
    for lc in logical_components:
        lc_hop = Hop("LA", "LogicalComponent", lc.name, lc.uuid, impact)
        functions = list(lc.allocated_functions)
        if not functions:
            paths.append([root, lc_hop])
            continue
        for lf in functions:
            lf_hop = Hop("LA", "LogicalFunction", lf.name, lf.uuid, impact)
            system_functions = list(lf.realized_system_functions)
            if not system_functions:
                paths.append([root, lc_hop, lf_hop])
                continue
            for sf in system_functions:
                sf_hop = Hop(
                    "SA", "SystemFunction", sf.name, sf.uuid, impact,
                    index.system_capabilities.get(sf.uuid, []),
                )
                activities = list(sf.realized_operational_activities)
                if not activities:
                    paths.append([root, lc_hop, lf_hop, sf_hop])
                    continue
                for oa in activities:
                    oa_hop = Hop(
                        "OA", "OperationalActivity", oa.name, oa.uuid, impact,
                        index.operational_capabilities.get(oa.uuid, []),
                    )
                    paths.append([root, lc_hop, lf_hop, sf_hop, oa_hop])
    return paths


def analyze(cve_data: Dict, index: ModelIndex, report: ImpactAnalysisReport) -> None:
    """Trace every corpus entry and fill the report"""
    entries = cve_data.get("cve_entries")
    if entries is None:
        raise ValueError("CVE report has no 'cve_entries' list")

    cache: Dict = {}
    for entry in entries:
        if platform_only(entry, cache):
            report.excluded.append(
                {
                    "cve_id": entry.get("cve_id", ""),
                    "component_id": str(entry.get("arcadia_allocation", {}).get("pa")),
                    "reason": "matched product listed by the NVD only as a platform (vulnerable=false)",
                }
            )
            continue
        report.cves_analyzed += 1
        component_id = entry.get("arcadia_allocation", {}).get("pa")
        pc = index.components.get(component_id)
        if pc is None:
            report.unresolved.append(
                {
                    "cve_id": entry.get("cve_id", ""),
                    "component_id": str(component_id),
                    "reason": "no PhysicalComponent with this Component_ID in the model",
                }
            )
            continue

        severity = entry.get("severity") or "UNSCORED"
        model_impact = _property(pc, "P07")
        if model_impact in IMPACT_DEGRADATION_MAP:
            initial_impact, source = model_impact, "model:P07_CVE_Impact_Assessment"
        else:
            initial_impact = SEVERITY_TO_IMPACT.get(severity, "LOW_MONITORING_ONLY")
            source = "corpus:severity"

        for hops in trace_component(pc, initial_impact, index):
            report.traceability_chains.append(
                TraceabilityChain(entry.get("cve_id", ""), component_id, severity, source, hops)
            )

    for chain in report.traceability_chains:
        for capability in chain.operational_capabilities:
            impact = mission_impact(chain.hops[-1].impact, index.capability_criticality.get(capability))
            current = report.mission_impacts.get(capability)
            if current is None or IMPACT_ORDER.index(impact) < IMPACT_ORDER.index(current):
                report.mission_impacts[capability] = impact


# ================================
# Report Generation
# ================================


def _chain_text(chain: TraceabilityChain) -> str:
    parts = []
    for hop in chain.hops:
        text = hop.name
        if hop.involved_in:
            text += f" [{', '.join(hop.involved_in)}]"
        parts.append(text)
    return " -> ".join(parts)


def generate_report(report: ImpactAnalysisReport, output_path: Path) -> None:
    """Generate JSON and Markdown impact analysis reports"""
    output_path.mkdir(parents=True, exist_ok=True)
    reaching_oc = [c for c in report.traceability_chains if c.operational_capabilities]

    json_path = output_path / "std_cve_impact_analysis_report.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "scan_date": report.scan_date,
                "model_path": report.model_path,
                "cve_report_path": report.cve_report_path,
                "summary": {
                    "cves_analyzed": report.cves_analyzed,
                    "cves_excluded_platform_only": len(report.excluded),
                    "cves_unresolved": len(report.unresolved),
                    "traceability_chains": len(report.traceability_chains),
                    "chains_reaching_operational_capability": len(reaching_oc),
                },
                "traceability_chains": [
                    {**asdict(c), "operational_capabilities": c.operational_capabilities}
                    for c in report.traceability_chains
                ],
                "unresolved": report.unresolved,
                "excluded": report.excluded,
                "mission_impacts": report.mission_impacts,
                "performance_metrics_ms": report.performance_metrics,
            },
            f,
            indent=2,
        )
    logger.info(f"JSON report saved: {json_path}")

    md_path = output_path / "std_cve_impact_analysis_report.md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# STD CVE Impact Analysis Report\n\n")
        f.write(f"**Analysis Date**: {report.scan_date}\n")
        f.write(f"**Model**: {report.model_path}\n")
        f.write(f"**CVE Report**: {report.cve_report_path}\n\n")

        f.write("## Summary\n\n")
        f.write(f"- **CVEs analyzed**: {report.cves_analyzed}\n")
        f.write(f"- **CVEs excluded (platform only)**: {len(report.excluded)}\n")
        f.write(f"- **CVEs without a model component**: {len(report.unresolved)}\n")
        f.write(f"- **Traceability chains**: {len(report.traceability_chains)}\n")
        f.write(f"- **Chains reaching an Operational Capability**: {len(reaching_oc)}\n\n")

        f.write("## Traceability Chains\n\n")
        f.write("| CVE | Component | Initial impact (source) | Chain | Reached |\n")
        f.write("|-----|-----------|-------------------------|-------|---------|\n")
        for chain in report.traceability_chains:
            f.write(
                f"| {chain.cve_id} | {chain.component_id} | "
                f"{chain.hops[0].impact} ({chain.impact_source}) | "
                f"{_chain_text(chain)} | {chain.hops[-1].layer} |\n"
            )

        if report.excluded:
            f.write("\n## Excluded (platform only)\n\n")
            for item in report.excluded:
                f.write(f"- {item['cve_id']} ({item['component_id']}): {item['reason']}\n")

        if report.unresolved:
            f.write("\n## Unresolved\n\n")
            for item in report.unresolved:
                f.write(f"- {item['cve_id']} ({item['component_id']}): {item['reason']}\n")

        if report.mission_impacts:
            f.write("\n## Operational Capability Impacts\n\n")
            for capability, impact in sorted(report.mission_impacts.items()):
                f.write(f"- **{capability}**: {impact}\n")

        f.write("\n## Performance Metrics (measured)\n\n")
        f.write("| Metric | Value |\n")
        f.write("|--------|-------|\n")
        for metric, value in report.performance_metrics.items():
            f.write(f"| {metric} | {value:.2f}ms |\n")

    logger.info(f"Markdown report saved: {md_path}")


# ================================
# Main Execution
# ================================


def main():
    parser = argparse.ArgumentParser(description="STD CVE Impact Analyzer - Sprint 16 Week 3")
    parser.add_argument("--model", type=Path, required=True, help="Path to the .aird model")
    parser.add_argument(
        "--cve-report",
        type=Path,
        required=True,
        help="Path to the STD CVE corpus JSON (e.g. data/std_cve_database_2026-07-19.json)",
    )
    parser.add_argument("--output", type=Path, default=Path("./reports"), help="Output directory")
    parser.add_argument("--verbose", action="store_true", help="Enable DEBUG logging")

    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    report = ImpactAnalysisReport(model_path=str(args.model), cve_report_path=str(args.cve_report))

    try:
        start = time.perf_counter()
        logger.info(f"Loading model: {args.model}")
        model = capellambse.MelodyModel(path=str(args.model))
        loaded = time.perf_counter()

        index = ModelIndex(model)
        analyze(load_cve_report(args.cve_report), index, report)
        traced = time.perf_counter()

        report.performance_metrics = {
            "model_load": (loaded - start) * 1000,
            "index_and_traversal": (traced - loaded) * 1000,
        }
        generate_report(report, args.output)

        logger.info("=" * 60)
        logger.info(
            f"CVEs analyzed: {report.cves_analyzed} (excluded, platform only: {len(report.excluded)}; "
            f"unresolved: {len(report.unresolved)})"
        )
        logger.info(f"Traceability chains: {len(report.traceability_chains)}")
        logger.info(f"Reports: {args.output}")
        logger.info("=" * 60)

    except Exception as e:
        logger.error(f"Impact analysis failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
