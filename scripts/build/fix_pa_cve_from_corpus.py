#!/usr/bin/env python3
"""
fix_pa_cve_from_corpus.py - Repopulate the STD CVE_Vulnerability_Properties of the Physical Components from the
frozen corpus (std_cve_database_2026-07-19.json).

The corpus snapshot is frozen by the author's decision (2026-07-19; a live NVD refresh was refused), so the values
come from it and not from std_cve_property_updater.py, which queries the NVD. The STD rule for impact and patch
priority is reused from that script (calculate_impact_assessment: CVSS x NASA class weight x environment), not
rewritten. For each component that carries the group and has corpus entries:
    P06 CVE_Affected_By      = the CVE ids the corpus allocates to its Component_ID
    P09 CVSS_Base_Score      = highest CVSS v3.1 among them
    P07 / P08                = calculate_impact_assessment(P09, P05 NASA class, P04 environment)
    P10 Last_CVE_Scan_Date   = corpus snapshot date
Components with corpus entries but without the group are listed, not created (scope of D-4).

Default is a dry run; --apply writes. Never run with the model open in Capella.

17/11/2026: corpus entries in which the NVD names the product only as a platform (vulnerable = false) are left out of
P06, with the same predicate as fix_std_thesis_alignment.platform_only. WARNING: --apply saves through capellambse
0.7.12, which on 16/11 duplicated PVMT values and dropped a FunctionRealization; prefer fix_std_thesis_alignment.py.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from _common import load_model  # noqa: E402

STD = HERE.parents[1] / "Modelo_ARCADIA" / "5. STD"
CORPUS = STD / "data" / "std_cve_database_2026-07-19.json"
sys.path.insert(0, str(STD / "scripts"))
from std_cve_property_updater import calculate_impact_assessment  # noqa: E402
from fix_std_thesis_alignment import platform_only  # noqa: E402

GROUP = "STD_Framework.CVE_Vulnerability"  # PVMT group since 30/11/2026 (was CVE_Vulnerability_Properties)


def grouped(pc) -> dict:
    """Property values of every group of the component, by name."""
    return {pv.name: pv for g in pc.property_value_groups for pv in g.property_values}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--apply", action="store_true", help="write the model (default: dry run)")
    args = ap.parse_args()

    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    snapshot = corpus["metadata"]["snapshot_date"]
    by_pc, cache = defaultdict(list), {}
    for e in corpus["cve_entries"]:
        if not platform_only(e, cache):
            by_pc[e["arcadia_allocation"].get("pa")].append(e)

    model = load_model()
    changed = 0
    for pc in model.search("PhysicalComponent"):
        cid = next((p.value for p in pc.property_values if p.name == "Component_ID"), None)
        entries = by_pc.get(cid, [])
        has_group = any(g.name == GROUP for g in pc.property_value_groups)
        if entries and not has_group:
            print(f"  [!] {cid} {pc.name}: {len(entries)} corpus entries, no {GROUP} group (not created; D-4)")
        if not (entries and has_group):
            continue
        props = grouped(pc)
        scores = [e["cvss_v31_score"] for e in entries if e.get("cvss_v31_score") is not None]
        cvss = max(scores) if scores else 0.0
        impact, priority = calculate_impact_assessment(
            cvss, props["P05_NASA_Software_Class"].value, props["P04_Deployment_Environment"].value)
        target = {
            "P06_CVE_Affected_By": ", ".join(e["cve_id"] for e in entries),
            "P09_CVSS_Base_Score": f"{cvss:.1f}",
            "P07_CVE_Impact_Assessment": impact,
            "P08_CVE_Patch_Priority": priority,
            "P10_Last_CVE_Scan_Date": snapshot,
        }
        for key, value in target.items():
            pv = props.get(key)
            if pv is None:
                print(f"[ABORT] {cid} has no {key}; nothing written")
                return 1
            if str(pv.value) == value:  # P09 is a float in the PVMT group, the target a string
                print(f"  [=] {cid}.{key} = {value[:60]}")
                continue
            print(f"  [~] {cid}.{key}: {str(pv.value)[:40]} -> {value[:60]}{'...' if len(value) > 60 else ''}")
            if args.apply:
                pv.value = value
            changed += 1

    if args.apply and changed:
        model.save()
        print(f"[saved] {changed} changes")
    elif not args.apply:
        print(f"[dry-run] {changed} changes; nothing written, re-run with --apply")
    return 0


if __name__ == "__main__":
    sys.exit(main())
