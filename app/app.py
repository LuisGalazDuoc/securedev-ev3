"""
@file app.py
@brief SecureDev - Aplicacion de ejemplo (VERSION VULNERABLE).

Basada en EV3/vulnerable_xss_flask.py. Solo se agregaron:
  - /metrics (prometheus-flask-exporter) para el monitoreo con Prometheus/Grafana.
  - host/port explicitos para ejecutarla dentro de la VM Kali.
  - comentarios de documentacion para Doxygen.
La vulnerabilidad original (XSS reflejado, CWE-79) se mantiene SIN CAMBIOS.
"""
from flask import Flask, request
from prometheus_flask_exporter import PrometheusMetrics

## Aplicacion Flask de SecureDev.
app = Flask(__name__)
## Exportador de metricas Prometheus (expone /metrics).
metrics = PrometheusMetrics(app)


@app.route('/')
def index():
    """
    @brief Endpoint principal: muestra el texto recibido en el parametro "input".

    Parametro de consulta (query string): input = texto ingresado por el usuario.
    @return HTML con el texto dentro de un titulo h1.
    @warning VULNERABLE a XSS reflejado (CWE-79): la entrada no se escapa.
    """
    # VULNERABILIDAD: La entrada del usuario se inserta directamente en la respuesta HTML sin escapado
    user_input = request.args.get('input', '')
    return f'<h1>{user_input}</h1>'


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
