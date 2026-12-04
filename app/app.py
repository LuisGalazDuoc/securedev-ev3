"""
SecureDev - Aplicacion de ejemplo (VERSION VULNERABLE - Commit 1)

Basada en EV3/vulnerable_xss_flask.py. Solo se agregaron:
  - /metrics (prometheus-flask-exporter) para el monitoreo con Prometheus/Grafana.
  - host/port explicitos para ejecutarla dentro de la VM Kali.
La vulnerabilidad original (XSS reflejado, CWE-79) se mantiene SIN CAMBIOS.
"""
from flask import Flask, request
from prometheus_flask_exporter import PrometheusMetrics

app = Flask(__name__)
metrics = PrometheusMetrics(app)  # expone /metrics


@app.route('/')
def index():
    # VULNERABILIDAD: La entrada del usuario se inserta directamente en la respuesta HTML sin escapado
    user_input = request.args.get('input', '')
    return f'<h1>{user_input}</h1>'


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
