#!/usr/bin/env python3
"""
Pipeline de regeneracao do corpus CVE do STD Framework.

Contrato: PIPELINE_SPEC_2026-07-19.md secoes 1.1-1.4, com a reconciliacao da 0-bis
(closure ETIQUETA via scope_tier, nao filtra).

Delimitacao epistemologica (secao 0): o corpus e insumo demonstrativo da aplicacao
da metodologia STD, nao medicao. Nenhuma contagem agregada dele derivada e resultado
academico. O bloco `metadata` gerado aqui existe para o gate do CI -- nao para ser
citado na tese.

Estagios:
  1. closure   -- resolve o universo de componentes e etiqueta o scope_tier
  2. query     -- consulta OSV.dev (purl) e NVD (CPE), persistindo respostas brutas
  3. emit      -- serializa o corpus com metadata COMPUTADO
  4. validate  -- valida contra std_cve_database.schema.json

Uso:
    python build_std_corpus.py --all
    python build_std_corpus.py --closure          # so o estagio 1 (offline)
    python build_std_corpus.py --query --emit     # requer rede

Sem NVD_API_KEY o rate limit publico e 5 req/30s; o pipeline respeita esse limite
em vez de degradar para dados parciais (secao 1.2). Falhas de consulta abortam o
componente e ficam registradas em `query_errors` -- nunca viram silencio.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------
# Caminhos
# --------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent            # .../5. STD/pipeline
STD_ROOT = HERE.parent                            # .../5. STD
DATA = STD_ROOT / "data"
RAW = DATA / "raw"
REPO = STD_ROOT.parents[2]                        # raiz do repositorio

MAP_FILE = HERE / "component_to_pa_map.json"
SCHEMA_FILE = HERE / "std_cve_database.schema.json"
CLOSURE_FILE = DATA / "closure.json"
CORPUS_FILE = DATA / "std_cve_database.json"

REQUIREMENTS = REPO / "03_space_simulator" / "backend" / "requirements.txt"

# Raizes varridas por AST para imports efetivos do segmento espacial e afins.
IMPORT_ROOTS = [
    "03_space_simulator/backend/blackbox",
    "03_space_simulator/steganography",
    "modules/communication",
    "modules/communication_channel",
    "modules/ground_segment",
]

# Exclusao declarada (secao 1.1): ferramentaria de pesquisa, nao componente do
# sistema modelado. Registrada no cabecalho do corpus, nao apenas omitida.
EXCLUSIONS = [
    {
        "path": "01_academic_research/SLR_PRISMA/requirements.txt",
        "reason": "Ferramentaria de pesquisa (jupyter, tornado, pandas) usada na revisao "
                  "sistematica; nao integra o sistema modelado no ARCADIA.",
    }
]

# Software declarado por componente fisico no PA (02_Physical_Components.md, tabela
# de alocacao PC_001..PC_012). ESTA e a pilha do SISTEMA MODELADO -- o closure de
# 03_space_simulator/backend/requirements.txt descreve o APARATO EXPERIMENTAL
# (API FastAPI de instrumentacao), que e coisa distinta. Cada entrada aloca ao seu
# PC real; nao ha alocacao por regra generica.
PA_SOFTWARE = [
    # PN_GROUND
    {"component": "python", "version": "3.11", "pc": "PC_001", "node": "PN_GROUND",
     "la": "LC_ENC_001", "cpe": "cpe:2.3:a:python:python:3.11.7:*:*:*:*:*:*:*"},
    {"component": "gnuradio", "version": "3.10", "pc": "PC_002", "node": "PN_GROUND",
     "la": "LC_TCP_SND_001", "cpe": "cpe:2.3:a:gnuradio:gnu_radio:3.10.0:*:*:*:*:*:*:*"},
    {"component": "reedsolo", "version": "1.7", "pc": "PC_003", "node": "PN_GROUND",
     "la": "LC_FRAG_001", "pypi": True},
    {"component": "pycryptodome", "version": "3.19.0", "pc": "PC_004", "node": "PN_GROUND",
     "la": "LC_INTEG_VAL_001", "pypi": True},
    # PN_CHANNEL
    {"component": "skyfield", "version": "1.46", "pc": "PC_005", "node": "PN_CHANNEL",
     "la": "LC_CHAN_001", "pypi": True},
    {"component": "gnuradio", "version": "3.10", "pc": "PC_006", "node": "PN_CHANNEL",
     "la": "LC_NOISE_001", "cpe": "cpe:2.3:a:gnuradio:gnu_radio:3.10.0:*:*:*:*:*:*:*"},
    # PN_SPACE
    {"component": "gnuradio", "version": "3.10", "pc": "PC_007", "node": "PN_SPACE",
     "la": "LC_TCP_RX_001", "cpe": "cpe:2.3:a:gnuradio:gnu_radio:3.10.0:*:*:*:*:*:*:*"},
    {"component": "numpy", "version": "1.24.0", "pc": "PC_008", "node": "PN_SPACE",
     "la": "LC_DEC_001", "pypi": True},
    {"component": "reedsolo", "version": "1.7", "pc": "PC_009", "node": "PN_SPACE",
     "la": "LC_REASM_001", "pypi": True},
    {"component": "pycryptodome", "version": "3.18.0", "pc": "PC_010", "node": "PN_SPACE",
     "la": "LC_INTEG_CHK_001", "pypi": True},
    # PN_MONITORING
    {"component": "influxdb", "version": "2.7", "pc": "PC_011", "node": "PN_MONITORING",
     "la": "LC_TELEM_001", "cpe": "cpe:2.3:a:influxdata:influxdb:2.7.0:*:*:*:*:*:*:*"},
    {"component": "grafana", "version": "10.2", "pc": "PC_012", "node": "PN_MONITORING",
     "la": "LC_PERF_001", "cpe": "cpe:2.3:a:grafana:grafana:10.2.0:*:*:*:*:*:*:*"},
]

# Sistemas operacionais declarados no PA (PA_HARDWARE_SOFTWARE_TRACEABILITY_MATRIX.md).
# Sao stack_derived porque o PA os declara explicitamente.
OS_DECLARED = [
    {"component": "debian_linux", "version": "12",
     "cpe": "cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*",
     "pa_ref": "SW_OS_003 (Raspberry Pi OS / Debian 12 Bookworm, space segment)"},
    {"component": "ubuntu_linux", "version": "22.04",
     "cpe": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*",
     "pa_ref": "SW_OS_002 (Ubuntu 22.04 LTS, ground/channel segments)"},
]

# Pilha COTS representativa -- REMOVIDA do corpus em 2026-07-19 (decisao do autor).
#
# Historico: a decisao (b) do autor (STD_DATA_AUDIT_2026-07-18.md secao 4) manteve
# estes componentes quando a alternativa em discussao era o closure do aparato
# experimental. O levantamento do PA real (02_Physical_Components.md, PC_001..PC_012)
# mudou a premissa: o PA declara sua propria pilha por componente fisico, e nenhum
# destes aparece nela. Mante-los significaria alocar CVEs a componentes que o modelo
# nao tem -- o oposto do que a rastreabilidade do STD demonstra.
#
# A lista fica registrada aqui, nao apagada: a remocao e auditavel e reversivel, e
# o `REMOVED_COTS_RATIONALE` acompanha o corpus em metadata.exclusions.
REMOVED_COTS = {
    "aiohttp": "3.9.0", "certifi": "2023.7.22", "cryptography": "36.0.0",
    "django": "4.2.0", "ecdsa": "0.18.0", "flask": "2.3.2",
    "gitpython": "3.1.40", "gunicorn": "21.0.0", "jinja2": "3.1.2",
    "pillow": "10.0.0", "requests": "2.31.0", "scikit-learn": "1.3.0",
    "setuptools": "68.0.0", "tornado": "6.3.0", "urllib3": "2.0.4",
    "werkzeug": "2.3.6", "netty": "4.1.100",
    # Bibliotecas base de Debian 12 -- sem manifest enumerado no PA, ver
    # os_base_libraries_note em component_to_pa_map.json.
    "glibc": "2.36", "openssl": "3.0.2", "curl": "7.88.1",
    "xz-utils": "5.6.0", "python": "3.11.7",
}

# Componentes nao-PyPI: consultados na NVD por CPE, nao no OSV por purl.
NON_PYPI_CPE = {
    "glibc": "cpe:2.3:a:gnu:glibc:2.36:*:*:*:*:*:*:*",
    "openssl": "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*",
    "curl": "cpe:2.3:a:haxx:curl:7.88.1:*:*:*:*:*:*:*",
    "xz-utils": "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
    "python": "cpe:2.3:a:python:python:3.11.7:*:*:*:*:*:*:*",
    "netty": "cpe:2.3:a:netty:netty:4.1.100:*:*:*:*:*:*:*",
}

USER_AGENT = "STD-Framework-Corpus-Pipeline/1.0 (PhD research, ITA)"


# --------------------------------------------------------------------------
# CVSS v3.1 -- score base computado do vetor
# --------------------------------------------------------------------------

def cvss31_base_score(vector: str) -> float | None:
    """Computa o score base CVSS v3.1 a partir do vetor.

    O OSV publica o vetor, nem sempre o numerico. Computar aqui e deterministico e
    auditavel (a formula e normativa, FIRST CVSS v3.1 secao 8.1); herdar um numerico
    de terceiro nao seria. A proveniencia registra qual caminho foi usado.
    """
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
    except ValueError:
        return None

    w_av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    w_ac = {"L": 0.77, "H": 0.44}
    w_ui = {"N": 0.85, "R": 0.62}
    w_cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope_changed = parts.get("S") == "C"
    w_pr = ({"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed
            else {"N": 0.85, "L": 0.62, "H": 0.27})

    try:
        av, ac = w_av[parts["AV"]], w_ac[parts["AC"]]
        pr, ui = w_pr[parts["PR"]], w_ui[parts["UI"]]
        c, i, a = w_cia[parts["C"]], w_cia[parts["I"]], w_cia[parts["A"]]
    except KeyError:
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = min((1.08 if scope_changed else 1.0) * (impact + exploitability), 10.0)
    # Roundup normativo (CVSS v3.1 Appendix A): arredonda para cima na 1a decimal.
    scaled = int(raw * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (int(scaled / 10000) + 1) / 10.0


def severity_band(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


# --------------------------------------------------------------------------
# Estagio 1 -- closure
# --------------------------------------------------------------------------

def resolve_ground_closure() -> dict[str, str]:
    """Closure transitivo de backend/requirements.txt via pip --report.

    --ignore-installed e obrigatorio: sem ele o pip reporta apenas o delta contra o
    ambiente local, o que faria o closure variar conforme a maquina que roda o build.
    """
    if not REQUIREMENTS.exists():
        raise SystemExit(f"ABORT: requirements nao encontrado: {REQUIREMENTS}")
    out = DATA / "_pip_report.json"
    cmd = [sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed",
           "--quiet", "--report", str(out), "-r", str(REQUIREMENTS)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 or not out.exists():
        raise SystemExit(f"ABORT: pip resolve falhou:\n{proc.stderr[:2000]}")
    report = json.loads(out.read_text(encoding="utf-8"))
    out.unlink(missing_ok=True)
    return {p["metadata"]["name"].lower(): p["metadata"]["version"]
            for p in report["install"]}


def resolve_segment_imports() -> dict[str, list[str]]:
    """Imports de terceiros efetivamente presentes no codigo dos segmentos (AST).

    AST em vez de regex: 'import x' dentro de string ou comentario nao conta, e
    um levantamento de superficie de ataque que superconta e tao ruim quanto um
    que subconta.
    """
    stdlib = set(sys.stdlib_module_names)
    local_roots = {Path(r).name for r in IMPORT_ROOTS} | {
        "steganography", "modules", "backend", "blackbox", "config",
        "encoders", "decoders", "rs_codec", "fragmentation",
        "multi_packet_encoders", "multi_packet_decoders",
        "tcp_hybla_transmitter", "orbital", "database", "main", "utils",
        "doppler_model", "packet_logging", "space_segment",
        "ground_station_module", "channel_simulator_module",
    }
    found: dict[str, set[str]] = {}
    for root in IMPORT_ROOTS:
        base = REPO / root
        if not base.exists():
            print(f"  AVISO: raiz de import ausente, ignorada: {root}")
            continue
        for f in base.rglob("*.py"):
            if "__pycache__" in str(f):
                continue
            try:
                tree = ast.parse(f.read_text(encoding="utf-8", errors="replace"))
            except SyntaxError:
                print(f"  AVISO: nao parseavel, ignorado: {f}")
                continue
            for node in ast.walk(tree):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    mods = [node.module.split(".")[0]]
                for m in mods:
                    if m in stdlib or m in local_roots:
                        continue
                    found.setdefault(m, set()).add(str(f.relative_to(REPO)))
    return {k: sorted(v) for k, v in sorted(found.items())}


def build_closure() -> dict:
    print("[1/4] closure")
    ground = resolve_ground_closure()
    print(f"  ground segment (transitivo): {len(ground)} pacotes")
    imports = resolve_segment_imports()
    print(f"  imports efetivos nos segmentos: {len(imports)} pacotes de terceiros")
    for k, files in imports.items():
        print(f"      {k} <- {len(files)} arquivo(s)")

    components: dict[str, dict] = {}

    # Fonte primaria de stack_derived: o software declarado por componente fisico
    # no PA. A chave inclui o PC porque o mesmo pacote em componentes diferentes
    # (ex.: pycryptodome 3.19 no PC_004 e 3.18 no PC_010) e alocacao distinta.
    for sw in PA_SOFTWARE:
        key = f"{sw['component']}@{sw['pc']}"
        components[key] = {
            "component": sw["component"], "version": sw["version"],
            "origin": "pa:declared_software", "scope_tier": "stack_derived",
            "pa": sw["pc"], "la": sw["la"], "node": sw["node"],
            "cpe": sw.get("cpe"), "pypi": sw.get("pypi", False),
        }

    # Evidencia de import no codigo: nao cria componente, ANOTA os que o PA declara.
    # Um pacote importado que o PA nao declara e lacuna de modelagem, nao componente
    # do sistema -- fica registrado como tal em vez de entrar por conta propria.
    declared_names = {sw["component"] for sw in PA_SOFTWARE}
    import_gaps = {k: v for k, v in imports.items() if k not in declared_names}
    for key, meta in components.items():
        if meta["component"] in imports:
            meta["evidence_files"] = imports[meta["component"]]

    for os_entry in OS_DECLARED:
        components[os_entry["component"]] = {
            "component": os_entry["component"], "version": os_entry["version"],
            "origin": "os:declared", "scope_tier": "stack_derived",
            "cpe": os_entry["cpe"], "pa_ref": os_entry["pa_ref"]}
    tiers: dict[str, int] = {}
    for c in components.values():
        tiers[c["scope_tier"]] = tiers.get(c["scope_tier"], 0) + 1
    closure = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "components": dict(sorted(components.items())),
        "counts": {"total": len(components), "by_scope_tier": tiers},
        "exclusions": EXCLUSIONS + [{
            "path": "03_space_simulator/backend/requirements.txt",
            "resolved_packages": len(ground),
            "reason": "Closure do APARATO EXPERIMENTAL (API FastAPI de instrumentacao), "
                      "nao do sistema modelado. O PA (02_Physical_Components.md) declara "
                      "a pilha do sistema por componente fisico -- e ela que compoe o "
                      "corpus. Mesmo criterio da exclusao da ferramentaria da SLR.",
        }, {
            "set": "representative_cots",
            "components": sorted(REMOVED_COTS),
            "reason": "Pilha COTS representativa removida do corpus em 2026-07-19. A "
                      "decisao (b) do autor os manteve quando a alternativa era o "
                      "closure do aparato experimental; o levantamento do PA real "
                      "(PC_001..PC_012) mudou a premissa -- o PA declara sua propria "
                      "pilha por componente fisico e nenhum destes aparece nela. "
                      "Alocar CVEs a componentes ausentes do modelo contradiria a "
                      "rastreabilidade que o STD demonstra. Remocao auditavel e "
                      "reversivel: a lista permanece em REMOVED_COTS no pipeline.",
        }],
        "import_gaps": {
            "$comment": "Pacotes importados no codigo dos segmentos que o PA NAO declara. "
                        "Sao lacuna de modelagem a resolver no PA, nao componentes do "
                        "corpus -- registrados para nao sumirem.",
            "packages": import_gaps,
        },
    }
    DATA.mkdir(parents=True, exist_ok=True)
    CLOSURE_FILE.write_text(json.dumps(closure, indent=2, ensure_ascii=False),
                            encoding="utf-8")
    print(f"  -> {len(components)} componentes ({tiers}) em {CLOSURE_FILE.name}")
    return closure


# --------------------------------------------------------------------------
# Estagio 2 -- consulta
# --------------------------------------------------------------------------

def http_json(url: str, payload: dict | None = None, timeout: int = 45) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"User-Agent": USER_AGENT}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    key = os.environ.get("NVD_API_KEY")
    if key and "nvd.nist.gov" in url:
        headers["apiKey"] = key
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_osv(name: str, version: str | None) -> dict:
    payload: dict = {"package": {"name": name, "ecosystem": "PyPI"}}
    if version:
        payload["version"] = version
    return http_json("https://api.osv.dev/v1/query", payload)


def query_nvd(cpe: str) -> dict:
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
           f"?cpeName={urllib.parse.quote(cpe)}&resultsPerPage=200")
    return http_json(url)


def run_queries(closure: dict) -> tuple[list[dict], list[dict]]:
    print("[2/4] consulta (OSV.dev + NVD)")
    RAW.mkdir(parents=True, exist_ok=True)
    has_key = bool(os.environ.get("NVD_API_KEY"))
    nvd_delay = 0.8 if has_key else 6.5  # 50/min com chave; 5/30s sem
    print(f"  NVD_API_KEY: {'presente' if has_key else 'AUSENTE -- rate limit publico'}"
          f" (delay {nvd_delay}s entre chamadas NVD)")

    entries: list[dict] = []
    errors: list[dict] = []
    comps = closure["components"]

    for idx, (key, meta) in enumerate(sorted(comps.items()), 1):
        name = meta["component"]
        ver = meta.get("version")
        tier = meta["scope_tier"]
        ts = datetime.now(timezone.utc).isoformat()

        # CPE de nivel de SO casa com milhares de CVEs; qualquer recorte seria
        # truncamento arbitrario -- precisamente o dado parcial que a secao 1.2
        # proibe. O SO permanece declarado no closure e sua superficie e rastreada
        # pelo Debian/Ubuntu Security Tracker, fora deste corpus demonstrativo.
        if meta.get("origin") == "os:declared":
            print(f"  [{idx:2}/{len(comps)}] {name:24} {tier:19} nao enumerado (SO)")
            continue

        # PyPI -> OSV por purl; o resto -> NVD por CPE.
        use_nvd = bool(meta.get("cpe")) or (
            not meta.get("pypi") and name in NON_PYPI_CPE)

        try:
            if use_nvd:
                cpe = meta.get("cpe") or NON_PYPI_CPE[name]
                raw = query_nvd(cpe)
                raw_path = RAW / f"nvd_{key.replace('/', '_').replace('@', '_at_')}.json"
                raw_path.write_text(json.dumps(raw, indent=1, ensure_ascii=False),
                                    encoding="utf-8")
                found = _entries_from_nvd(raw, name, ver, cpe, tier, raw_path, ts)
                time.sleep(nvd_delay)
            else:
                raw = query_osv(name, ver)
                raw_path = RAW / f"osv_{key.replace('/', '_').replace('@', '_at_')}.json"
                raw_path.write_text(json.dumps(raw, indent=1, ensure_ascii=False),
                                    encoding="utf-8")
                purl = f"pkg:pypi/{name}" + (f"@{ver}" if ver else "")
                found = _entries_from_osv(raw, name, ver, purl, tier, raw_path, ts)
            for f in found:
                f["_closure_key"] = key
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                json.JSONDecodeError) as exc:
            # Falha registrada, nunca silenciada: um componente sem resposta e
            # diferente de um componente sem vulnerabilidade.
            errors.append({"component": name, "error": f"{type(exc).__name__}: {exc}",
                           "timestamp": ts})
            print(f"  [{idx:2}/{len(comps)}] {name:24} ERRO: {type(exc).__name__}")
            continue

        entries.extend(found)
        print(f"  [{idx:2}/{len(comps)}] {name:24} {tier:19} {len(found):3} CVE(s)")

    return entries, errors


def _entries_from_osv(raw, name, ver, purl, tier, raw_path, ts) -> list[dict]:
    out = []
    for v in raw.get("vulns", []):
        aliases = v.get("aliases", [])
        cve_id = next((a for a in aliases if a.startswith("CVE-")), v.get("id"))
        vector, score, deriv = None, None, None
        for sev in v.get("severity", []):
            if sev.get("type", "").startswith("CVSS_V3"):
                vector = sev.get("score")
                score = cvss31_base_score(vector)
                deriv = "computed_from_vector"
                break
        cwes = [x for x in (v.get("database_specific", {}) or {}).get("cwe_ids", []) or []]
        out.append({
            "cve_id": cve_id, "component": name, "version": ver, "purl": purl,
            "cvss_v31_score": score, "cvss_v31_vector": vector,
            "severity": severity_band(score), "cwe": cwes,
            "summary": (v.get("summary") or "").strip() or None,
            "scope_tier": tier,
            "provenance": {"source": "OSV.dev", "query_timestamp": ts,
                           "matched_cpe": None, "matched_purl": purl,
                           "raw_response": str(raw_path.relative_to(DATA.parent)),
                           "score_derivation": deriv, "divergence": None,
                           "osv_id": v.get("id")},
        })
    return out


def _entries_from_nvd(raw, name, ver, cpe, tier, raw_path, ts) -> list[dict]:
    out = []
    for item in raw.get("vulnerabilities", []):
        cve = item.get("cve", {})
        metrics = (cve.get("metrics") or {}).get("cvssMetricV31") or []
        score = vector = deriv = None
        if metrics:
            cd = metrics[0].get("cvssData", {})
            score = cd.get("baseScore")
            vector = cd.get("vectorString")
            deriv = "reported"
        cwes = [d.get("value") for w in cve.get("weaknesses", [])
                for d in w.get("description", []) if d.get("value", "").startswith("CWE-")]
        desc = next((d.get("value") for d in cve.get("descriptions", [])
                     if d.get("lang") == "en"), None)
        out.append({
            "cve_id": cve.get("id"), "component": name, "version": ver,
            "purl": None, "cvss_v31_score": score, "cvss_v31_vector": vector,
            "severity": severity_band(score), "cwe": sorted(set(cwes)),
            "summary": (desc or "").strip()[:400] or None, "scope_tier": tier,
            "provenance": {"source": "NVD API v2.0", "query_timestamp": ts,
                           "matched_cpe": cpe, "matched_purl": None,
                           "raw_response": str(raw_path.relative_to(DATA.parent)),
                           "score_derivation": deriv, "divergence": None},
        })
    return out


# --------------------------------------------------------------------------
# Estagio 3 -- serializacao com metadata COMPUTADO
# --------------------------------------------------------------------------

def allocate(entries: list[dict], closure: dict) -> None:
    amap = json.loads(MAP_FILE.read_text(encoding="utf-8"))
    rules = {r["match"]: r for r in amap["allocation_rules"]}
    overrides = {k: v for k, v in amap["component_overrides"].items()
                 if not k.startswith("$")}
    sa_oa = {r["match"]: (r["sa"], r["oa"]) for r in amap["allocation_rules"]}
    for e in entries:
        key = e.pop("_closure_key", e["component"])
        meta = closure["components"][key]
        origin = meta["origin"].split("+")[0]

        # Software declarado no PA: a alocacao PA/LA vem do proprio modelo, nao de
        # regra generica. E o unico caminho em que PA e LA nao sao julgamento novo.
        if origin == "pa:declared_software":
            sa, oa = sa_oa.get("pa:declared_software", ("SF_12", "OC_002"))
            e["arcadia_allocation"] = {"pa": meta["pa"], "la": meta["la"],
                                       "sa": sa, "oa": oa}
            e["physical_node"] = meta["node"]
            continue

        name = e["component"]
        if name in overrides:
            o = overrides[name]
            e["arcadia_allocation"] = {k: o[k] for k in ("pa", "la", "sa", "oa")}
            e["scope_tier"] = o.get("scope_tier", e["scope_tier"])
            continue
        rule = rules.get(origin) or rules["cots:representative"]
        e["arcadia_allocation"] = {k: rule[k] for k in ("pa", "la", "sa", "oa")}


def emit(entries: list[dict], closure: dict, errors: list[dict]) -> dict:
    print("[3/4] serializacao")
    allocate(entries, closure)

    # Deduplicacao: o OSV devolve o GHSA e o CVE como registros distintos quando um
    # e alias do outro. Sem isto o mesmo CVE conta duas vezes no mesmo componente.
    # Criterio de sobrevivencia: o registro mais informativo (com CWE, com score),
    # nunca "o primeiro que chegou".
    best: dict[tuple, dict] = {}
    for e in entries:
        k = (e["cve_id"], e["component"], e.get("version"),
             e["arcadia_allocation"]["pa"])
        cur = best.get(k)
        if cur is None:
            best[k] = e
            continue
        rank = lambda x: (bool(x.get("cwe")), x.get("cvss_v31_score") is not None,
                          bool(x.get("summary")))
        if rank(e) > rank(cur):
            best[k] = e
    dropped = len(entries) - len(best)
    if dropped:
        print(f"  deduplicacao: {dropped} registro(s) alias removido(s)")
    entries = list(best.values())
    entries.sort(key=lambda e: (-(e["cvss_v31_score"] or 0), e["cve_id"] or ""))

    sev: dict[str, int] = {}
    tier: dict[str, int] = {}
    for e in entries:
        s = e["severity"] or "UNSCORED"
        sev[s] = sev.get(s, 0) + 1
        tier[e["scope_tier"]] = tier.get(e["scope_tier"], 0) + 1

    corpus = {
        "metadata": {
            "schema_version": "2.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "snapshot_date": datetime.now(timezone.utc).date().isoformat(),
            "total_cves": len(entries),
            "total_components": len({e["component"] for e in entries}),
            "counts_computed": True,
            "severity_distribution": dict(sorted(sev.items())),
            "scope_tier_distribution": dict(sorted(tier.items())),
            "sources": ["OSV.dev /v1/query", "NVD API v2.0 /cves/2.0"],
            "closure": closure["counts"],
            "exclusions": closure["exclusions"],
            "query_errors": errors,
            "not_enumerated": [
                {"component": o["component"], "version": o["version"],
                 "pa_ref": o["pa_ref"],
                 "reason": "CPE de nivel de sistema operacional casa com milhares de "
                           "CVEs; qualquer recorte seria truncamento arbitrario. O SO "
                           "permanece declarado no closure e sua superficie de "
                           "vulnerabilidade e rastreada pelo Debian/Ubuntu Security "
                           "Tracker, fora deste corpus demonstrativo."}
                for o in OS_DECLARED
            ],
            "epistemic_note": (
                "Corpus demonstrativo da aplicacao da metodologia STD, nao medicao. "
                "Nenhuma contagem agregada deste bloco e resultado academico nem deve "
                "ser reportada na tese (PIPELINE_SPEC_2026-07-19.md secao 0). Este "
                "metadata existe para o gate de integridade do CI."
            ),
        },
        "cve_entries": entries,
    }
    return corpus


# --------------------------------------------------------------------------
# Estagio 4 -- validacao
# --------------------------------------------------------------------------

def validate(corpus: dict) -> list[str]:
    """Validacao estrutural + a invariante que causou a divergencia 48/52."""
    print("[4/4] validacao")
    problems: list[str] = []
    md = corpus["metadata"]
    entries = corpus["cve_entries"]

    if md.get("counts_computed") is not True:
        problems.append("metadata.counts_computed != true (bloco editado a mao?)")
    if md["total_cves"] != len(entries):
        problems.append(f"metadata.total_cves={md['total_cves']} != {len(entries)} entradas")
    real_comps = len({e["component"] for e in entries})
    if md["total_components"] != real_comps:
        problems.append(f"metadata.total_components={md['total_components']} != {real_comps}")
    if sum(md["severity_distribution"].values()) != len(entries):
        problems.append("severity_distribution nao soma o total de entradas")
    if sum(md["scope_tier_distribution"].values()) != len(entries):
        problems.append("scope_tier_distribution nao soma o total de entradas")

    for i, e in enumerate(entries):
        for field in ("cve_id", "component", "scope_tier", "arcadia_allocation", "provenance"):
            if not e.get(field):
                problems.append(f"entrada[{i}] sem campo obrigatorio '{field}'")
        if e.get("scope_tier") not in ("stack_derived", "representative_cots"):
            problems.append(f"entrada[{i}] scope_tier invalido: {e.get('scope_tier')}")
        raw = (e.get("provenance") or {}).get("raw_response")
        if raw and not (DATA.parent / raw).exists():
            problems.append(f"entrada[{i}] raw_response inexistente: {raw}")

    try:
        import jsonschema  # opcional
        jsonschema.validate(corpus, json.loads(SCHEMA_FILE.read_text(encoding="utf-8")))
        print("  jsonschema: OK")
    except ImportError:
        print("  jsonschema ausente -- validacao estrutural interna aplicada "
              "(instale jsonschema para o gate completo do CI)")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"jsonschema: {exc}")
    return problems


# --------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--closure", action="store_true")
    ap.add_argument("--query", action="store_true")
    ap.add_argument("--emit", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out", default=str(CORPUS_FILE))
    args = ap.parse_args()
    if args.all:
        args.closure = args.query = args.emit = True
    if not any((args.closure, args.query, args.emit)):
        ap.error("escolha ao menos um estagio (--closure/--query/--emit/--all)")

    closure = build_closure() if args.closure else json.loads(
        CLOSURE_FILE.read_text(encoding="utf-8"))

    if not args.query:
        print("\nEstagio de consulta nao solicitado -- encerrando apos o closure.")
        return 0

    entries, errors = run_queries(closure)
    if not args.emit:
        print(f"\n{len(entries)} entradas coletadas; --emit nao solicitado.")
        return 0

    corpus = emit(entries, closure, errors)
    problems = validate(corpus)
    if problems:
        print("\nFALHA DE VALIDACAO -- corpus NAO escrito:")
        for p in problems:
            print(f"  - {p}")
        return 1

    Path(args.out).write_text(json.dumps(corpus, indent=2, ensure_ascii=False),
                              encoding="utf-8")
    md = corpus["metadata"]
    print(f"\nOK -> {args.out}")
    print(f"  snapshot     : {md['snapshot_date']}")
    print(f"  entradas     : {md['total_cves']} sobre {md['total_components']} componentes")
    print(f"  scope_tier   : {md['scope_tier_distribution']}")
    print(f"  severidade   : {md['severity_distribution']}")
    if errors:
        print(f"  ATENCAO: {len(errors)} componente(s) com erro de consulta "
              f"-- registrados em metadata.query_errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
