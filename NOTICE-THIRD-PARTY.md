# Third-party data

The licenses in `LICENSE.md` do not cover the third-party records below. They remain under the terms of their sources.

- **National Vulnerability Database (NVD).** The files `Modelo_ARCADIA/5. STD/data/raw/nvd_*.json` are responses of the
  NVD CVE API 2.0. This product uses data from the NVD API but is not endorsed or certified by the NVD.
- **OSV.** The files `Modelo_ARCADIA/5. STD/data/raw/osv_*.json` are responses of the OSV API (osv.dev). The records they
  carry come from the PyPA Advisory Database (`PYSEC-*`) and the GitHub Advisory Database (`GHSA-*`), both published
  under the Creative Commons Attribution 4.0 International license.

The CVE identifiers, CVSS scores and descriptions quoted in `std_cve_database_2026-07-19.json` come from these sources.

No third-party software is bundled. The scripts depend on `capellambse` (Apache License 2.0) and `requests`
(Apache License 2.0), installed separately (`requirements.txt`).
