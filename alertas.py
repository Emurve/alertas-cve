"""Alertas de vulnerabilidades filtradas por tu stack, explicadas por un LLM y enviadas a Telegram.

Uso:  python alertas.py            -> consulta, redacta y envía
      python alertas.py --dry-run  -> solo imprime lo que avisaría (no llama al LLM, no envía, no guarda)
"""
import json
import os
import re
import sys
import time
import tomllib
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).parent
VISTOS = BASE / "vistos.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GH_URL = "https://api.github.com/advisories"
CRITICO = 9.0  # CVSS a partir del cual un CVE de NVD se considera crítico


def get_json(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "alertas-cve", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def coincide(texto, palabras):
    """True si alguna palabra aparece como palabra completa (php no casa con phpmyadmin)."""
    return any(re.search(rf"\b{re.escape(p.lower())}\b", texto.lower()) for p in palabras)


# ---------- Fuentes: cada una devuelve una lista de alertas {id, fuente, producto, url, datos} ----------

def kev(cfg, desde):
    alertas = []
    for v in get_json(KEV_URL)["vulnerabilities"]:
        if v["dateAdded"] < desde.isoformat():
            continue
        for p in cfg["producto"]:
            if coincide(f'{v["vendorProject"]} {v["product"]}', p["kev"]):
                alertas.append({
                    "id": v["cveID"], "fuente": "CISA KEV (explotada activamente)", "producto": p["nombre"],
                    "url": f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}',
                    "datos": {k: v.get(k) for k in ("vulnerabilityName", "shortDescription", "requiredAction",
                                                     "dueDate", "knownRansomwareCampaignUse", "notes")},
                })
                break
    return alertas


def gravedad(cve):
    """CVSS más alto del CVE, lo haya puntuado NVD u otro organismo (el fabricante, CISA...)."""
    metricas = cve.get("metrics", {})
    notas = [m["cvssData"]["baseScore"] for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
             for m in metricas.get(version, [])]
    return max(notas, default=0)


def nvd(cfg, desde):
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    ahora = datetime.now(timezone.utc)
    alertas = []
    for p in cfg["producto"]:
        if not p.get("cpe"):
            continue
        q = urllib.parse.urlencode({
            "virtualMatchString": p["cpe"],  # sin cvssV3Severity: ignora los CVE que NVD aún no ha puntuado
            "pubStartDate": f"{desde.isoformat()}T00:00:00.000", "pubEndDate": ahora.strftime("%Y-%m-%dT%H:%M:%S.000"),
        })
        for item in get_json(f"{NVD_URL}?{q}", headers).get("vulnerabilities", []):
            c = item["cve"]
            if gravedad(c) < CRITICO:
                continue
            desc = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
            alertas.append({
                "id": c["id"], "fuente": "NVD (CVSS crítico)", "producto": p["nombre"],
                "url": f'https://nvd.nist.gov/vuln/detail/{c["id"]}',
                "datos": {"descripcion": desc, "cvss": gravedad(c),
                          "referencias": [r["url"] for r in c.get("references", [])][:5]},
            })
        time.sleep(0.7 if headers else 6.5)  # límite NVD: 5 peticiones/30 s sin API key
    return alertas


def github(cfg, desde):
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f'Bearer {os.environ["GITHUB_TOKEN"]}'
    alertas = []
    for eco, paquetes in cfg.get("paquetes", {}).items():
        if not paquetes:
            continue
        q = urllib.parse.urlencode({"ecosystem": eco, "affects": ",".join(paquetes), "severity": "critical",
                                    "published": f">={desde.isoformat()}", "per_page": 100})
        for a in get_json(f"{GH_URL}?{q}", headers):
            vulns = [{"paquete": v["package"]["name"], "afectadas": v.get("vulnerable_version_range"),
                      "corregida": v.get("first_patched_version")} for v in a.get("vulnerabilities", [])]
            alertas.append({
                "id": a.get("cve_id") or a["ghsa_id"], "fuente": "GitHub Advisories", "producto": f"{eco}: " +
                ", ".join(dict.fromkeys(v["paquete"] for v in vulns)), "url": a["html_url"],
                "datos": {"resumen": a.get("summary"), "descripcion": (a.get("description") or "")[:3000],
                          "cvss": (a.get("cvss") or {}).get("score"), "versiones": vulns},
            })
    return alertas


def recopilar(cfg, desde):
    """Junta todas las fuentes; si un CVE sale en varias, combina sus datos. KEV va primero."""
    todas = {}
    for fuente in (kev, github, nvd):
        try:
            lista = fuente(cfg, desde)
        except Exception as e:  # una fuente caída no debe tumbar las demás
            print(f"AVISO: falló {fuente.__name__}: {e}", file=sys.stderr)
            continue
        for a in lista:
            if a["id"] in todas:
                todas[a["id"]]["datos"].update({f'{k} ({a["fuente"]})': v for k, v in a["datos"].items()})
                todas[a["id"]]["fuente"] += f' + {a["fuente"]}'
            else:
                todas[a["id"]] = a
    return list(todas.values())


# ---------- Redacción y envío ----------

PROMPT = """Eres analista de ciberseguridad. Escribe en español una alerta para Telegram dirigida a un estudiante \
de Ingeniería Informática. Texto plano (sin Markdown), máximo 1200 caracteres, con este formato:

🚨 <título corto> (<ID>)
Producto: <producto afectado>
Qué es: <1-2 frases claras>
Impacto: <qué puede hacer un atacante; di si se está explotando activamente>
Qué hacer:
- <versión a la que actualizar>
- <mitigación temporal si no puede actualizar>
Más info: <url>

Usa solo los datos que te doy. Si no consta la versión corregida, dilo y remite al aviso del fabricante. No inventes."""


def redactar(alerta, cfg):
    import anthropic  # import aquí para que --dry-run funcione sin la librería instalada
    kwargs = {}
    if "haiku" not in cfg["modelo"]:  # Haiku no admite fallback en servidor
        kwargs = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    r = anthropic.Anthropic().beta.messages.create(
        model=cfg["modelo"], max_tokens=16000, output_config={"effort": "low"}, system=PROMPT,
        messages=[{"role": "user", "content": json.dumps(alerta, ensure_ascii=False)}], **kwargs,
    )
    texto = "".join(b.text for b in r.content if b.type == "text").strip()
    if r.stop_reason == "refusal" or not texto:
        return basico(alerta)
    return texto


def mensaje(alerta, cfg):
    """Texto final del aviso: con LLM si hay clave y responde; si no, la plantilla."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        try:
            return redactar(alerta, cfg)
        except Exception as e:  # sin saldo, sin red, modelo retirado...: el aviso tiene que llegar igual
            print(f'AVISO: falló el LLM con {alerta["id"]}: {e}', file=sys.stderr)
    return basico(alerta)


def basico(a):
    """Mensaje sin LLM (modo gratis, o si el modelo falla), montado con los datos de las fuentes."""
    # quita el sufijo " (fuente)" de los datos combinados; reversed para que gane la primera fuente (KEV)
    d = {k.split(" (")[0]: v for k, v in reversed(a["datos"].items())}
    lineas = [f'🚨 {a["id"]} — {a["producto"]}', f'Fuente: {a["fuente"]}']
    if d.get("vulnerabilityName") or d.get("resumen"):
        lineas.append(f'Qué es: {d.get("vulnerabilityName") or d.get("resumen")}')
    if d.get("cvss"):
        lineas.append(f'Gravedad: CVSS {d["cvss"]}')
    if d.get("knownRansomwareCampaignUse") == "Known":
        lineas.append("⚠️ Usada en campañas de ransomware")
    detalle = d.get("shortDescription") or d.get("descripcion") or ""
    if detalle:
        lineas.append(f'Detalle: {detalle[:700]}')
    hacer = [f'- Actualiza {v["paquete"]} a {v["corregida"]} o superior (afectadas: {v["afectadas"]})'
             if v.get("corregida") else f'- {v["paquete"]}: aún sin versión corregida (afectadas: {v["afectadas"]})'
             for v in d.get("versiones", [])]
    enlace = re.search(r"https?://[^\s;]+", d.get("notes") or "")
    if enlace:  # en KEV, la primera URL de notes suele ser el aviso/parche del fabricante
        hacer.append(f"- Aplica el parche del fabricante cuanto antes: {enlace[0]}")
    lineas += ["Qué hacer:", *(hacer or ["- Revisa el aviso del fabricante y actualiza a la última versión."])]
    lineas.append(f'Más info: {a["url"]}')
    return "\n".join(lineas)


def enviar(texto, html=False):
    datos = {"chat_id": os.environ["TELEGRAM_CHAT_ID"], "text": texto[:4096], "disable_web_page_preview": "true"}
    if html:
        datos["parse_mode"] = "HTML"
    datos = urllib.parse.urlencode(datos).encode()
    url = f'https://api.telegram.org/bot{os.environ["TELEGRAM_TOKEN"]}/sendMessage'
    urllib.request.urlopen(urllib.request.Request(url, data=datos), timeout=30).read()


def preparar(dry):
    """Comprobaciones comunes a los dos scripts antes de empezar."""
    if hasattr(sys.stdout, "reconfigure"):  # la consola de Windows no siempre es UTF-8 y los avisos llevan emojis
        sys.stdout.reconfigure(encoding="utf-8")
    faltan = [v for v in ("TELEGRAM_TOKEN", "TELEGRAM_CHAT_ID") if not os.environ.get(v)]
    if faltan and not dry:
        sys.exit(f"Faltan variables de entorno: {', '.join(faltan)}. Para probar sin enviar, usa --dry-run.")


def explotada(alerta):
    """True si la alerta viene de CISA KEV, sola o combinada con otra fuente."""
    return "CISA KEV" in alerta["fuente"]


def hay_que_avisar(alerta, vistos):
    if alerta["id"] not in vistos:
        return True  # nunca se ha avisado de este CVE
    previo = vistos[alerta["id"]]
    ya_avisada_explotada = isinstance(previo, dict) and previo["explotada"]
    if explotada(alerta) and not ya_avisada_explotada:
        return True  # ya se avisó, pero ahora se está explotando
    return False


def main():
    dry = "--dry-run" in sys.argv
    preparar(dry)
    cfg = tomllib.loads((BASE / "stack.toml").read_text(encoding="utf-8"))
    vistos = json.loads(VISTOS.read_text()) if VISTOS.exists() else {}
    alertas = recopilar(cfg, date.today() - timedelta(days=cfg["dias"]))
    nuevas = [a for a in alertas if hay_que_avisar(a, vistos)][: cfg["max_alertas"]]
    print(f"{len(alertas)} coincidencias, {len(nuevas)} nuevas")
    fallidas = 0
    try:
        for a in nuevas:
            if dry:
                print("\n" + basico(a))
                continue
            try:
                enviar(mensaje(a, cfg))
            except OSError as e:  # un envío fallido no bloquea los demás; se reintenta en la próxima ejecución
                print(f'AVISO: no se pudo enviar {a["id"]}: {e}', file=sys.stderr)
                fallidas += 1
                continue
            vistos[a["id"]] = {"fecha": date.today().isoformat(), "explotada": explotada(a)}
    finally:
        if not dry:  # guarda lo enviado aunque falle a mitad, para no repetir avisos
            VISTOS.write_text(json.dumps(vistos, indent=1, sort_keys=True))
    if fallidas:
        sys.exit(f"{fallidas} avisos sin enviar")  # deja la ejecución en rojo en GitHub Actions


if __name__ == "__main__":
    main()
