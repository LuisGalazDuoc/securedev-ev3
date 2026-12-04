# Informe de revisiones de seguridad y vulnerabilidades – SecureDev

> Completar los campos `<...>` con los datos reales de la VM (N° de build, commit, fechas).

## 1. Alcance
| Campo | Valor |
|---|---|
| Aplicación | SecureDev (`app/app.py`, basada en `vulnerable_xss_flask.py`) |
| Repositorio | `<URL del repo GitHub>` |
| Entorno | VM Kali Linux en Oracle VirtualBox (Jenkins, ZAP, Prometheus, Grafana nativos) |
| Herramientas | pytest, Bandit, Semgrep, pipenv, pip-audit, OWASP ZAP, Dependabot, Doxygen |

## 2. Revisiones realizadas (una fila por revisión)
| # | Fecha | Etapa SDLC | Tipo de revisión | Herramienta | Build / Commit | Resultado |
|---|---|---|---|---|---|---|
| R1 | `<fecha>` | Codificación | Revisión manual de código | Lectura de código | commit `<hash1>` | XSS reflejado en `index()` |
| R2 | `<fecha>` | Test | Pruebas unitarias de seguridad | pytest | Build #`<n>` | `test_xss_reflejado_escapado` FALLA |
| R3 | `<fecha>` | Analyze | SAST | Semgrep (regla `flask-xss-reflejado-sin-escape`) | Build #`<n>` | 1 hallazgo ERROR (CWE-79) |
| R4 | `<fecha>` | Analyze | SAST | Bandit | Build #`<n>` | 1 Medium: B104 `app.run(host="0.0.0.0")`. No detecta el XSS (no modela f-strings HTML) → justifica usar Semgrep |
| R5 | `<fecha>` | Dependency Management | SCA | pipenv + pip-audit + Dependabot | Build #`<n>` | `<N>` CVE en Werkzeug, Jinja2, gunicorn (`Pipfile.lock`) |
| R6 | `<fecha>` | Security Test (staging) | DAST | OWASP ZAP | Build #`<n>` | XSS Reflejado (High) + cabeceras ausentes (Medium/Low) |
| R7 | `<fecha>` | Re-test | Todas las anteriores | Pipeline completo | Build #`<m>` | 0 hallazgos High, despliegue OK |

## 3. Vulnerabilidades identificadas
### V-01 Cross-Site Scripting reflejado
| Campo | Detalle |
|---|---|
| Ubicación | `app/app.py`, función `index()`, `return f'<h1>{user_input}</h1>'` |
| Clasificación | CWE-79 · OWASP Top 10 A03:2021 Injection |
| Severidad | Alta (ZAP: High / Medium confidence) |
| Vector | `GET /?input=<script>alert(1)</script>` |
| Impacto | Ejecución de JavaScript en el navegador de la víctima: robo de cookies/sesión, phishing, defacement |
| Evidencia | PoC con curl y navegador, alerta ZAP 40012, hallazgo Semgrep, test fallido (capturas `<n>`) |
| Mitigación | `markupsafe.escape()` sobre la entrada, validación de longitud, CSP y demás cabeceras, detección + métrica `xss_attempts_total` |
| Verificación | Build #`<m>`: test pasa, Semgrep 0, ZAP sin alerta High; PoC devuelve `&lt;script&gt;` |

### V-02 Cabeceras de seguridad ausentes
| Campo | Detalle |
|---|---|
| Alertas ZAP | Content Security Policy Header Not Set, Missing Anti-clickjacking Header, X-Content-Type-Options Header Missing, Server Leaks Version Information, etc. |
| Clasificación | CWE-693 / CWE-1021 / CWE-200 · OWASP A05:2021 Security Misconfiguration |
| Mitigación | `@app.after_request security_headers()` en `parches/app.py` |

### V-03 Dependencias con vulnerabilidades conocidas
| Paquete | Versión inicial | CVE / ID (pip-audit) | Versión corregida |
|---|---|---|---|
| Werkzeug | 3.0.0 | `<IDs>` | `<versión>` |
| Jinja2 | 3.1.2 | `<IDs>` | `<versión>` |
| gunicorn | 21.2.0 | `<IDs>` | `<versión>` |
Clasificación: OWASP A06:2021 Vulnerable and Outdated Components. Ver `dependencias.md`.

## 4. Correcciones aplicadas (antes / después)
```diff
- return f'<h1>{user_input}</h1>'
+ if SUSPICIOUS.search(user_input):
+     XSS_ATTEMPTS.labels(endpoint="/").inc()
+     log.warning("Posible intento de XSS desde %s: %r", request.remote_addr, user_input[:200])
+ if len(user_input) > MAX_INPUT_LEN:
+     return "<h1>Entrada demasiado larga</h1>", 400
+ return f'<h1>{escape(user_input)}</h1>'
```
| Control | Antes (build #`<n>`) | Después (build #`<m>`) |
|---|---|---|
| pytest | 1 fallo | 3/3 OK |
| Semgrep | 1 ERROR | 0 |
| Bandit | 1 Medium (B104) | 0 |
| pip-audit | `<N>` vulnerabilidades | 0 |
| ZAP High | 1 (XSS reflejado) | 0 |
| ZAP Medium/Low | `<n>` | `<n>` (residuales, justificadas) |
| Estado pipeline | UNSTABLE, sin despliegue | SUCCESS, desplegado |
