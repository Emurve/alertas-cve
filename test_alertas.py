"""Tests sin red:  python -m unittest"""
import contextlib
import io
import json
import os
import tempfile
import tomllib
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.error import URLError

import alertas
import noticias

CFG = {"dias": 7, "max_alertas": 10, "modelo": "claude-haiku-5-5", "producto": []}


def alerta(id="CVE-1", fuente="KEV", **datos):
    return {"id": id, "fuente": fuente, "producto": "PHP", "url": "https://ejemplo.test", "datos": datos}


class Coincidencias(unittest.TestCase):
    def test_solo_palabras_completas(self):
        self.assertTrue(alertas.coincide("PHP PHP", ["php"]))
        self.assertTrue(alertas.coincide("Microsoft Windows", ["microsoft windows"]))
        self.assertFalse(alertas.coincide("phpMyAdmin phpMyAdmin", ["php"]))

    def test_kev_filtra_por_fecha_y_producto(self):
        def v(id, producto, fecha):
            return {"cveID": id, "vendorProject": producto, "product": producto, "dateAdded": fecha}
        catalogo = {"vulnerabilities": [v("CVE-1", "PHP", "2026-12-10"), v("CVE-2", "PHP", "2026-01-01"),
                                        v("CVE-3", "Otro", "2026-12-10")]}
        cfg = {"producto": [{"nombre": "PHP", "kev": ["php"]}]}
        with mock.patch.object(alertas, "get_json", return_value=catalogo):
            self.assertEqual([a["id"] for a in alertas.kev(cfg, date(2026, 12, 1))], ["CVE-1"])


    def test_nvd_cuenta_las_puntuaciones_de_otros_organismos(self):
        def v(id, *notas):
            return {"cve": {"id": id, "descriptions": [], "metrics": {
                "cvssMetricV31": [{"type": t, "cvssData": {"baseScore": n}} for t, n in notas]}}}
        datos = {"vulnerabilities": [v("CVE-1", ("Secondary", 9.6)), v("CVE-2", ("Primary", 7.5)), v("CVE-3"),
                                     v("CVE-4", ("Primary", 8.8), ("Secondary", 9.1))]}
        cfg = {"producto": [{"nombre": "X", "kev": ["x"], "cpe": "cpe:x"}]}
        with mock.patch.object(alertas, "get_json", return_value=datos), mock.patch("time.sleep"):
            r = alertas.nvd(cfg, date(2026, 12, 1))
        self.assertEqual([(a["id"], a["datos"]["cvss"]) for a in r], [("CVE-1", 9.6), ("CVE-4", 9.1)])


class Recopilar(unittest.TestCase):
    def test_combina_fuentes_y_tolera_una_caida(self):
        def github(cfg, desde):
            raise RuntimeError("caída")
        with mock.patch.object(alertas, "kev", lambda c, d: [alerta(x=1)]), \
             mock.patch.object(alertas, "github", github), \
             mock.patch.object(alertas, "nvd", lambda c, d: [alerta(fuente="NVD", cvss=9.8)]), \
             contextlib.redirect_stderr(io.StringIO()):
            r = alertas.recopilar({}, None)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["fuente"], "KEV + NVD")
        self.assertIn("Gravedad: CVSS 9.8", alertas.basico(r[0]))


class Mensajes(unittest.TestCase):
    def test_dice_a_que_version_actualizar(self):
        a = alerta(resumen="SQLi", versiones=[{"paquete": "django", "afectadas": "< 5.2.9", "corregida": "5.2.9"}])
        self.assertIn("Actualiza django a 5.2.9", alertas.basico(a))

    def test_avisa_si_no_hay_version_corregida(self):
        a = alerta(versiones=[{"paquete": "django", "afectadas": "< 6", "corregida": None}])
        self.assertIn("aún sin versión corregida", alertas.basico(a))

    def test_saca_solo_el_enlace_de_las_notas_de_cisa(self):
        a = alerta(notes="This vulnerability affects... please see: https://parche.test/1 ; https://nvd.test/2")
        self.assertIn("cuanto antes: https://parche.test/1\n", alertas.basico(a))

    def test_si_falla_el_llm_usa_la_plantilla(self):
        a = alerta(resumen="SQLi")
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "prueba"}), \
             mock.patch.object(alertas, "redactar", side_effect=RuntimeError("sin saldo")), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(alertas.mensaje(a, CFG), alertas.basico(a))


class Envio(unittest.TestCase):
    def ejecutar(self, encontradas, enviar, vistos=None):
        """Ejecuta main() con las fuentes y Telegram simulados. Devuelve (vistos.json, código de salida)."""
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "vistos.json"
            if vistos:
                ruta.write_text(json.dumps(vistos))
            entorno = {"TELEGRAM_TOKEN": "prueba", "TELEGRAM_CHAT_ID": "1", "ANTHROPIC_API_KEY": ""}
            with mock.patch.object(alertas, "VISTOS", ruta), mock.patch.object(alertas, "enviar", enviar), \
                 mock.patch.object(alertas, "recopilar", return_value=encontradas), \
                 mock.patch.dict(os.environ, entorno), mock.patch("sys.argv", ["alertas.py"]), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                salida = None
                try:
                    alertas.main()
                except SystemExit as e:
                    salida = e.code
            return json.loads(ruta.read_text()), salida

    def test_no_repite_avisos(self):
        enviar = mock.Mock()
        vistos, salida = self.ejecutar([alerta("CVE-1"), alerta("CVE-2")], enviar, {"CVE-1": "2026-12-01"})
        self.assertEqual(enviar.call_count, 1)
        self.assertEqual(set(vistos), {"CVE-1", "CVE-2"})
        self.assertIsNone(salida)

    def test_un_envio_fallido_no_bloquea_los_demas_y_se_reintenta(self):
        enviar = mock.Mock(side_effect=[URLError("rechazado"), None])
        vistos, salida = self.ejecutar([alerta("CVE-1"), alerta("CVE-2")], enviar)
        self.assertEqual(set(vistos), {"CVE-2"})  # CVE-1 no se marca: saldrá en la próxima ejecución
        self.assertEqual(salida, "1 avisos sin enviar")

    def test_vuelve_a_avisar_si_empieza_a_explotarse(self):
        enviar = mock.Mock()

        # Ejecución 1: llega por NVD, se avisa
        vistos, _ = self.ejecutar([alerta("CVE-1", fuente="NVD")], enviar)
        self.assertEqual(enviar.call_count, 1)

        # Ejecución 2: ahora está en CISA KEV, se avisa otra vez
        vistos, _ = self.ejecutar([alerta("CVE-1", fuente="CISA KEV (explotada activamente)")], enviar, vistos)
        self.assertEqual(enviar.call_count, 2)

        # Ejecución 3: sigue en KEV, ya no se avisa
        vistos, _ = self.ejecutar([alerta("CVE-1", fuente="CISA KEV (explotada activamente)")], enviar, vistos)
        self.assertEqual(enviar.call_count, 2)

    def test_respeta_el_maximo_de_avisos(self):
        enviar = mock.Mock()
        muchas = [alerta(f"CVE-{n}") for n in range(15)]
        self.ejecutar(muchas, enviar)
        self.assertEqual(enviar.call_count, 10)  # max_alertas en stack.toml; el resto sale en la próxima ejecución


class Noticias(unittest.TestCase):
    RSS = (b"<rss><channel><item><title>A &amp; B</title><link>http://a</link>"
           b"<pubDate>Mon, 15 Dec 2026 08:00:00 +0100</pubDate></item></channel></rss>")
    ATOM = (b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>C</title><link href="http://c"/>'
            b"<updated>2026-12-15T07:00:00Z</updated></entry></feed>")

    def test_lee_rss_y_atom(self):
        self.assertEqual(noticias.leer_feed(self.RSS)[0][1:], ("A & B", "http://a"))
        self.assertEqual(noticias.leer_feed(self.ATOM)[0][1:], ("C", "http://c"))

    def test_quita_repetidas_y_escapa_html(self):
        cat = {"feeds": ["http://uno", "http://dos"]}
        desde = datetime(2026, 12, 15, tzinfo=timezone.utc) - timedelta(hours=24)
        with mock.patch("urllib.request.urlopen", side_effect=lambda *a, **k: io.BytesIO(self.RSS)):
            texto = noticias.resumen("Prueba", cat, desde, 8)
        self.assertEqual(texto.count("A &amp; B"), 1)


class Configuracion(unittest.TestCase):
    def test_stack_toml_es_valido(self):
        cfg = tomllib.loads((alertas.BASE / "stack.toml").read_text(encoding="utf-8"))
        self.assertTrue(all(p["nombre"] and p["kev"] for p in cfg["producto"]))
        self.assertTrue(all(c["feeds"] for c in cfg["noticias"]["categoria"].values()))


if __name__ == "__main__":
    unittest.main()
