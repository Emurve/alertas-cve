"""Resumen diario de noticias por categoría (RSS/Atom) a Telegram. Gratis, sin LLM.

Uso:  python noticias.py            -> envía un mensaje por categoría
      python noticias.py --dry-run  -> solo imprime
"""
import html
import re
import sys
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from alertas import BASE, enviar, preparar

ATOM = "{http://www.w3.org/2005/Atom}"


def fecha(texto):
    try:
        d = parsedate_to_datetime(texto)  # RSS: "Mon, 15 Dec 2026 08:00:00 +0100"
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(texto.strip().replace("Z", "+00:00"))  # Atom: ISO 8601
        except (AttributeError, ValueError):
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def leer_feed(xml):
    """Devuelve [(fecha, titulo, enlace)] de un RSS 2.0 o Atom."""
    raiz = ET.fromstring(xml)
    items = []
    for it in raiz.iter("item"):
        items.append((fecha(it.findtext("pubDate")), it.findtext("title", ""), it.findtext("link", "")))
    for e in raiz.iter(f"{ATOM}entry"):
        enlace = e.find(f"{ATOM}link")
        items.append((fecha(e.findtext(f"{ATOM}published") or e.findtext(f"{ATOM}updated")),
                      e.findtext(f"{ATOM}title", ""), enlace.get("href", "") if enlace is not None else ""))
    return [(f, t.strip(), l.strip()) for f, t, l in items if f and t]


def resumen(nombre, cat, desde, maximo):
    items = []
    for url in cat["feeds"]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (alertas-cve)"})
            with urllib.request.urlopen(req, timeout=30) as r:
                items += leer_feed(r.read())
        except Exception as e:  # un feed caído no debe tumbar el resto
            print(f"AVISO: falló {url}: {e}", file=sys.stderr)
    palabras = [p.lower() for p in cat.get("palabras", [])]
    vistos, elegidos = set(), []
    for f, t, l in sorted(items, reverse=True):
        clave = re.sub(r"\W+", "", t.lower())  # la misma noticia en dos feeds
        if f < desde or clave in vistos or (palabras and not any(p in t.lower() for p in palabras)):
            continue
        vistos.add(clave)
        elegidos.append(f'• <a href="{html.escape(l)}">{html.escape(t)}</a>')
    if not elegidos:
        return None
    return f"<b>{html.escape(nombre)}</b> — {datetime.now():%d/%m}\n\n" + "\n".join(elegidos[:maximo])


def main():
    dry = "--dry-run" in sys.argv
    preparar(dry)
    cfg = tomllib.loads((BASE / "stack.toml").read_text(encoding="utf-8"))["noticias"]
    # Ventana fija de 24 h sin estado; si una ejecución se salta un día, esas noticias no llegan.
    desde = datetime.now(timezone.utc) - timedelta(hours=24)
    for nombre, cat in cfg["categoria"].items():
        texto = resumen(nombre, cat, desde, cfg["max_por_categoria"])
        if texto:
            print(texto + "\n") if dry else enviar(texto, html=True)


if __name__ == "__main__":
    main()
