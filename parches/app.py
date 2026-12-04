"""
@file app.py
@brief SecureDev - Aplicacion de ejemplo (VERSION CORREGIDA).

Mitigaciones aplicadas sobre el XSS reflejado (CWE-79 / OWASP A03:2021):
  1. Codificacion de salida: markupsafe.escape() antes de insertar la entrada en HTML.
  2. Validacion de entrada: longitud maxima (MAX_INPUT_LEN).
  3. Cabeceras de seguridad HTTP (CSP, X-Content-Type-Options, X-Frame-Options, ...).
  4. Deteccion y registro de payloads sospechosos -> metrica xss_attempts_total
     (Prometheus/Grafana) + log WARNING (journalctl -u securedev).
  5. debug=False y sin exponer trazas de error.

Copiar este archivo sobre app/app.py:   cp parches/app.py app/app.py
"""
import logging
import re

from flask import Flask, request
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics

## Largo maximo permitido para el parametro "input" (validacion de entrada).
MAX_INPUT_LEN = 100

## Patrones tipicos de XSS: solo se usan para DETECTAR y alertar (monitoreo).
## La proteccion real es escape() (codificacion de salida), no esta lista negra.
SUSPICIOUS = re.compile(
    r"(<\s*script|javascript:|on\w+\s*=|<\s*img|<\s*svg|<\s*iframe|alert\s*\(|document\.cookie)",
    re.IGNORECASE,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
## Logger de la aplicacion (se lee con: journalctl -u securedev).
log = logging.getLogger("securedev")

## Aplicacion Flask de SecureDev.
app = Flask(__name__)
## Exportador de metricas Prometheus (expone /metrics).
metrics = PrometheusMetrics(app)

## Contador Prometheus de intentos de XSS detectados, por endpoint.
XSS_ATTEMPTS = Counter(
    "xss_attempts_total",
    "Peticiones con payloads sospechosos de XSS detectados",
    ["endpoint"],
)


@app.after_request
def security_headers(resp):
    """
    @brief Agrega cabeceras de seguridad HTTP a todas las respuestas.

    @param resp Respuesta Flask generada por el endpoint.
    @return La misma respuesta con CSP, X-Frame-Options, X-Content-Type-Options, etc.
    """
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; img-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Server"] = "SecureDev"  # oculta la version de gunicorn/werkzeug
    return resp


@app.route('/')
def index():
    """
    @brief Endpoint principal: muestra el texto recibido en el parametro "input".

    Parametro de consulta (query string): input = texto ingresado por el usuario.
    @return HTML con el texto ESCAPADO dentro de un titulo h1, o HTTP 400 si es muy largo.
    @note Mitigacion de XSS reflejado (CWE-79) mediante markupsafe.escape().
    """
    user_input = request.args.get('input', '')

    if SUSPICIOUS.search(user_input):
        XSS_ATTEMPTS.labels(endpoint="/").inc()
        log.warning("Posible intento de XSS desde %s: %r", request.remote_addr, user_input[:200])

    if len(user_input) > MAX_INPUT_LEN:
        return "<h1>Entrada demasiado larga</h1>", 400

    # MITIGACION: la entrada se codifica (escape) antes de insertarse en el HTML
    return f'<h1>{escape(user_input)}</h1>'


@app.errorhandler(Exception)
def handle_error(err):
    """
    @brief Manejador global de errores: registra el error sin exponer trazas al usuario.

    @param err Excepcion no controlada.
    @return Mensaje generico con HTTP 500.
    """
    log.exception("Error no controlado")
    return "<h1>Error interno</h1>", 500


if __name__ == "__main__":
    # Solo para pruebas locales: escucha en loopback (Bandit B104 corregido).
    # En produccion la app la sirve gunicorn (deploy/securedev.service).
    app.run(host="127.0.0.1", port=5000, debug=False)
