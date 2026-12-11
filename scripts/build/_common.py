#!/usr/bin/env python3
"""
_common.py - Shared helpers for the ARCADIA model build pipeline (capellambse).

Single source of truth for the target Capella model path and small idempotent
helpers reused by every build_*.py / fix_*.py script.

Target model: capella_space_project/Modelo_capella/Modelo_capella.aird
Override with env var CAPELLA_MODEL_PATH.

Author: PhD Research Project (STD Framework) - build pipeline consolidation
"""
from __future__ import annotations

import os
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

# Repo-relative default model path (this file lives in 05_MBSE/scripts/build/)
_DEFAULT_MODEL = (
    Path(__file__).resolve().parents[2]
    / "capella_space_project"
    / "Modelo_capella"
    / "Modelo_capella.aird"
)

MODEL_PATH = Path(os.environ.get("CAPELLA_MODEL_PATH", str(_DEFAULT_MODEL)))


def load_model():
    """Open the target MelodyModel, failing loudly if it is missing."""
    import capellambse  # imported lazily so --help works without the dep

    if not MODEL_PATH.exists():
        print(f"[ERROR] Model not found: {MODEL_PATH}")
        sys.exit(1)
    print(f"[load] {MODEL_PATH}")
    return capellambse.MelodyModel(str(MODEL_PATH))


def get_by_name(element_list, name):
    """Return the first element in element_list whose .name == name, else None."""
    for el in element_list:
        if getattr(el, "name", None) == name:
            return el
    return None


def set_props(element, props: dict):
    """Idempotently set property_values (skip names already present)."""
    existing = {pv.name for pv in element.property_values}
    for k, v in props.items():
        if k not in existing:
            element.property_values.create(name=str(k), value=str(v))
