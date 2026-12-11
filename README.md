# STD Framework — Capella model, scripts and frozen CVE corpus

Companion repository of the doctoral thesis *STD Framework: Integrating Cybersecurity Vulnerability Traceability into
MBSE for Space Systems* (Instituto Tecnológico de Aeronáutica, 2026). It holds the three artifacts the thesis uses to
demonstrate the Security Traceability Dimension (STD): the ARCADIA case-study model in Capella, the scripts of the three
STD algorithms (Algorithms 1 to 3 of the thesis), and the vulnerability corpus frozen on 19 July 2026.

The STD records security as PVMT properties of existing ARCADIA elements: 26 properties, 18 core and 8 domain-specific.
It does not add a layer or extend the Capella metamodel.

## Contents

```
capella_space_project/Modelo_capella/   Capella 7.0.1 project: OA, SA, LA and PA of a COTS-based CubeSat system
Modelo_ARCADIA/5. STD/scripts/          Algorithm 1 (property populator), 3 (impact analyzer), and the STD rule
Modelo_ARCADIA/5. STD/pipeline/         Algorithm 2, step 1: corpus builder, JSON schema, component-to-PA map
Modelo_ARCADIA/5. STD/data/             frozen corpus (2026-07-19), component closure, raw NVD and OSV responses
scripts/build/                          Algorithm 2, step 2: maps the corpus onto the physical components (P06-P10)
```

The folder layout repeats the one of the research repository, so that the scripts run unchanged, as they produced the
results of the thesis. Two files differ from the research repository: `scripts/build/fix_std_thesis_alignment.py` is an
extract holding only the function that step 2 of Algorithm 2 imports, and the `metadata` block of the corpus has its
notes translated into English and shortened (the 37 CVE entries are unchanged).

## Requirements

- Capella 7.0.1 with the PVMT add-on, to open the model (`File > Import > Existing Projects into Workspace`).
- Python 3.11 or later, and `pip install -r requirements.txt` (`capellambse` 0.7.12, `requests`).

## Running the algorithms

Run from the repository root. Reports are written to the folder given in `--output`; no script below writes the model.

Algorithm 3, impact propagation from the frozen corpus up to the operational capabilities:

```
python "Modelo_ARCADIA/5. STD/scripts/std_cve_impact_analyzer.py" \
  --model capella_space_project/Modelo_capella/Modelo_capella.aird \
  --cve-report "Modelo_ARCADIA/5. STD/data/std_cve_database_2026-07-19.json" --output reports/impact
```

The console summary of the published model reads `CVEs analyzed: 33 (excluded, platform only: 4; unresolved: 0)` and
`Traceability chains: 79`. The four excluded entries are those whose matched product the NVD lists only as a platform
(`vulnerable=false`); the same predicate keeps them out of P06 in the model.

Algorithm 1, security asset properties proposed for the logical and physical components:

```
python "Modelo_ARCADIA/5. STD/scripts/std_pvmt_property_populator.py" \
  --model capella_space_project/Modelo_capella/Modelo_capella.aird --output reports/populate
```

This script reads the Python environment where it runs (`pip freeze`) to build the package inventory, so its report
describes that environment.

Algorithm 2, step 1, corpus ingestion (`pipeline/build_std_corpus.py`). Stage 1 (`--closure`) derives the component
universe from the source code of the space-system simulator, which is not part of this repository; the closure it
produced is frozen in `data/closure.json`. Stages 2 and 3 (`--query --emit`) query OSV and the NVD again and write a
new corpus with today's records, not the snapshot of 19 July 2026. By default it writes `data/std_cve_database.json`;
the frozen file is not overwritten.

Algorithm 2, step 2, mapping of the corpus onto properties P06 to P10 of the physical components:

```
python scripts/build/fix_pa_cve_from_corpus.py
```

The default is a dry run. The script was run on 17 November 2026, when the STD groups were plain property groups named
`CVE_Vulnerability_Properties`. On 30 November 2026 the groups became PVMT groups (`STD_Framework.CVE_Vulnerability`)
with the same values, so on the published model the script reports that the group is absent. Changing the constant
`GROUP` to `STD_Framework.CVE_Vulnerability` makes the dry run compare the model with the corpus: P06, P07, P08 and P10
match on the four components, and P09 differs only in type (a PVMT Float against the text the script writes). Do not
use `--apply`: saving through `capellambse` 0.7.12 duplicated PVMT values on a test copy.

`std_cve_property_updater.py` is included because step 2 imports from it the STD rule (CVSS base score × software
class weight × deployment environment). Its own command-line mode queries the NVD live with a generic CPE and is not the
ingestion path of the thesis.

## Scope

The model and the corpus are a demonstration of the method on one case study built by the author. The corpus is input
to that demonstration, not a measurement: no aggregate count derived from it is a result of the thesis. The model was
checked by the author; it has not been evaluated by an external team or against an operational mission.

## License

Not open source. Free for academic, educational and other noncommercial research use; commercial use requires a separate
license. Code under the PolyForm Noncommercial License 1.0.0; model and authored data under CC BY-NC 4.0; third-party
records under the terms of their sources. See `LICENSE.md`, `NOTICE-THIRD-PARTY.md` and `COMMERCIAL.md`.

## Citation

Cite the thesis (`CITATION.cff`): Silvio Roberto Assunção de Oliveira Filho, *STD Framework: Integrating Cybersecurity
Vulnerability Traceability into MBSE for Space Systems*, doctoral thesis, Instituto Tecnológico de Aeronáutica, São José
dos Campos, 2026.
