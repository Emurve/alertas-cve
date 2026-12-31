# Alertas CVE

[![tests](https://github.com/Emurve/alertas-cve/actions/workflows/tests.yml/badge.svg)](https://github.com/Emurve/alertas-cve/actions/workflows/tests.yml)

Cada día se publican decenas de vulnerabilidades y casi ninguna te afecta. Este proyecto vigila **solo las tecnologías que usas** y te avisa por Telegram con lo importante: qué es, cómo de grave es y a qué versión actualizar.

Se ejecuta cada hora en GitHub Actions, sin servidor ni base de datos y sin tener el ordenador encendido.

```text
🚨 CVE-2026-132092 — pip: Django
Fuente: GitHub Advisories
Qué es: Django vulnerable to SQL injection in range and in lookups involving percent signs
Gravedad: CVSS 9.8
Detalle: An issue was discovered in Django 6.1 before 6.1.4, 6.0 before 6.0.11, and 5.2 before 5.2.20. (...)
Qué hacer:
- Actualiza Django a 5.2.20 o superior (afectadas: >= 5.2, < 5.2.20)
- Actualiza Django a 6.0.11 o superior (afectadas: >= 6.0, < 6.0.11)
- Actualiza Django a 6.1.4 o superior (afectadas: >= 6.1, < 6.1.4)
Más info: https://github.com/advisories/GHSA-c7wh-8726-4mmj
```

*Salida real del modo de prueba, con el detalle recortado.*

## Cómo funciona

```mermaid
flowchart LR
    A[GitHub Actions<br>cada hora] --> B[CISA KEV<br>explotadas ahora]
    A --> C[NVD<br>críticas]
    A --> D[GitHub Advisories<br>librerías]
    B & C & D --> E[Filtrar por stack.toml<br>y unir repetidas]
    E --> F{¿Ya avisada?<br>vistos.json}
    F -- no --> G[Redactar:<br>plantilla o Claude]
    G --> H[Telegram]
```

Además, `noticias.py` manda cada mañana un resumen de titulares por categoría a partir de fuentes RSS y Atom.

| Archivo | Para qué |
|---|---|
| `stack.toml` | Tecnologías, librerías y noticias que se vigilan |
| `alertas.py` | Consulta las fuentes, filtra, redacta y envía |
| `noticias.py` | Resumen diario de noticias |
| `test_alertas.py` | Tests, sin conexión a internet |
| `vistos.json` | Avisos ya enviados (lo crea el propio workflow) |

## Pruébalo

Necesitas Python 3.12 o superior. No hay que instalar nada más ni tener claves:

```bash
python alertas.py --dry-run    # muestra los avisos sin enviar nada
python noticias.py --dry-run
python -m unittest             # tests
```

Sin clave de NVD, `alertas.py` tarda alrededor de medio minuto, porque respeta el límite de peticiones de su API.

## Úsalo con tu stack

> **Hazlo en un repositorio privado.** `stack.toml`, `vistos.json` y los registros de Actions revelan qué software usas.

1. Crea un repositorio **privado** con una copia de este código y edita `stack.toml`.
2. En Telegram, habla con `@BotFather`, crea un bot con `/newbot` y escríbele un mensaje. Tu chat id aparece en `https://api.telegram.org/bot<TOKEN>/getUpdates`.
3. En *Settings → Secrets and variables → Actions*, crea estos secretos:

   | Secreto | ¿Obligatorio? |
   |---|---|
   | `TELEGRAM_TOKEN` y `TELEGRAM_CHAT_ID` | Sí |
   | `NVD_API_KEY` | No, pero acelera las consultas ([gratis](https://nvd.nist.gov/developers/request-an-api-key)) |
   | `ANTHROPIC_API_KEY` | No. De pago: Claude redacta el aviso en español |

4. En la pestaña *Variables* de esa misma página, crea `AVISOS_ACTIVOS` con el valor `true`. Sin ella, los envíos están apagados.
5. Lánzalo a mano la primera vez: *Actions → alertas → Run workflow*.

## Decisiones

- **GitHub Actions en vez de un servidor.** Valoré [Watcher](https://github.com/thalesgroup-cert/Watcher), pero levanta varios contenedores y está pensado para equipos de seguridad de empresas. Para uso personal basta un script programado.
- **Sin base de datos.** Un JSON guardado en el repositorio recuerda qué se ha enviado, y cada cambio queda en el historial.
- **La IA es opcional.** Sin clave, o si la API falla, el aviso sale de una plantilla: una alerta de seguridad no puede depender de un servicio de pago.
- **Un fallo no tumba el resto.** Si una fuente cae, se usan las demás. Si un envío falla, se mandan los otros, ese se reintenta a la hora siguiente y la ejecución queda en rojo.
- **Solo la biblioteca estándar.** La única dependencia es la de Claude, y solo se instala si hay clave.

## Limitaciones

- NVD puede tardar días en analizar un CVE nuevo, así que algunos llegan antes por CISA KEV.
- Se filtra por producto, no por versión: puede avisarte de un fallo que tu versión ya tiene corregido.
- Si un CVE ya avisado empieza a explotarse más tarde y entra en CISA KEV, no se vuelve a avisar.
- Sin IA, las descripciones llegan en inglés, tal como las publica cada fuente.

## Licencia

[MIT](LICENSE)
