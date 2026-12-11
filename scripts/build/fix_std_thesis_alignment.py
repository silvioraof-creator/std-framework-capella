#!/usr/bin/env python3
"""
fix_std_thesis_alignment.py - extract: only platform_only(), imported by fix_pa_cve_from_corpus.py.
The function and the STD_DIR constant are copied unchanged from the research repository.
"""
from __future__ import annotations

import json
from pathlib import Path

STD_DIR = Path(__file__).resolve().parents[2] / "Modelo_ARCADIA" / "5. STD"


def platform_only(entry: dict, cache: dict) -> bool:
    """True if the NVD lists the matched product only as a platform (vulnerable=false) for this CVE."""
    prov = entry.get("provenance") or {}
    raw, cpe = prov.get("raw_response"), prov.get("matched_cpe")
    if not raw or not cpe:
        return False  # OSV records and unmatched entries carry no CPE configuration to read
    path = STD_DIR / raw.replace("\\", "/")
    if path not in cache:
        cache[path] = {v["cve"]["id"]: v["cve"] for v in json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"]}
    cve = cache[path].get(entry["cve_id"])
    if cve is None:
        raise SystemExit(f"[ABORT] {entry['cve_id']} not in {path.name}")
    product = ":".join(cpe.split(":")[3:5]) + ":"  # vendor:product:
    flags = {m["vulnerable"] for conf in cve.get("configurations", []) for node in conf.get("nodes", [])
             for m in node.get("cpeMatch", []) if product in m["criteria"]}
    return flags == {False}
