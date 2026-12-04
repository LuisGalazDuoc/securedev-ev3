"""Pruebas unitarias de seguridad para la app SecureDev.

- test_funcional: la app responde correctamente con entrada normal.
- test_xss_reflejado_escapado: el payload XSS NO debe volver ejecutable.
  -> FALLA con la version vulnerable (commit 1) y PASA con la corregida (commit 2).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from app import app  # noqa: E402

PAYLOAD = "<script>alert(1)</script>"


def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_funcional():
    r = client().get("/?input=hola")
    assert r.status_code == 200
    assert b"<h1>hola</h1>" in r.data


def test_xss_reflejado_escapado():
    r = client().get("/", query_string={"input": PAYLOAD})
    assert b"<script>" not in r.data, "XSS reflejado: el payload se devuelve sin escapar"
    assert b"&lt;script&gt;" in r.data


def test_metrics_expuesto():
    r = client().get("/metrics")
    assert r.status_code == 200
    assert b"flask_http_request_total" in r.data
