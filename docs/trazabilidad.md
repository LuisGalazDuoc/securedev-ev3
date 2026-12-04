# Matriz de trazabilidad DevSecOps – SecureDev

## Requisito → actividad → evidencia
| ID | Requisito (instrucciones EV3) | Etapa SDLC | Actividad / herramienta | Commit | Build Jenkins | Artefacto / evidencia | Estado |
|---|---|---|---|---|---|---|---|
| T1.1 | Pipeline CI/CD con construcción, pruebas y despliegue | Integración / Despliegue | `Jenkinsfile` (Build, Test, Deploy) | `<hash>` | #1.. | Stage View, consola | ✔ |
| T1.2 | Revisiones continuas sobre código vulnerable | Codificación / Pruebas | pytest, Bandit, Semgrep en cada commit | `<hash1>` | #`<n>` | `pytest.xml`, `semgrep.json`, `bandit.html` | ✔ |
| T1.3 | Corregir vulnerabilidades | Codificación | `parches/app.py` → `app/app.py` | `<hash2>` | #`<m>` | diff, build SUCCESS | ✔ |
| T1.4 | Documentar revisiones y correcciones | Documentación | `docs/informe-vulnerabilidades.md` | `<hash>` | — | informe | ✔ |
| T2.1 | Integrar OWASP ZAP en Jenkins | Pruebas (DAST) | stage `DAST (OWASP ZAP en staging)` | `<hash>` | #`<n>` | `zap-report.html/json` | ✔ |
| T2.2 | Ejecutar pruebas y documentar resultados | Pruebas | Comparación ZAP antes/después | — | #`<n>` / #`<m>` | reporte ZAP, tabla | ✔ |
| T3.1 | Configurar Grafana | Operación | Prometheus + Grafana + dashboard | — | — | captura dashboard | ✔ |
| T3.2 | Monitorear en tiempo real | Operación | alertas + simulación de incidente | — | — | captura alerta | ✔ |
| T3.3 | Documentar monitoreo e incidentes | Operación | `docs/monitoreo-incidentes.md` | — | — | INC-001 | ✔ |
| T4.1 | Gestión de dependencias con Dependabot | Mantenimiento | `.github/dependabot.yml` | `<hash>` | — | alertas/PR GitHub | ✔ |
| T4.2 | Actualizar dependencias sin nuevas vulnerabilidades | Mantenimiento | merge PR + pip-audit | `<hash3>` | #`<k>` | `pip-audit.json` vacío | ✔ |
| T4.3 | Documentar gestión de dependencias | Documentación | `docs/dependencias.md` | — | — | registro | ✔ |
| T5.1 | Documentación y trazabilidad del pipeline | Todas | esta matriz + `build-info.txt` en cada build | — | todos | artefactos archivados | ✔ |

## Historial de builds (completar desde Jenkins → Build History)
| Build | Fecha | Commit | Cambio | pytest | Semgrep | pip-audit | ZAP High | Resultado | Desplegado |
|---|---|---|---|---|---|---|---|---|---|
| #1 | `<...>` | `<hash1>` | Versión vulnerable inicial | 1 fallo | 1 | `<N>` | 1 | UNSTABLE | No |
| #2 | `<...>` | `<hash2>` | Fix XSS + cabeceras | OK | 0 | `<N>` | 0 | UNSTABLE | No |
| #3 | `<...>` | `<hash3>` | Merge PR Dependabot | OK | 0 | 0 | 0 | SUCCESS | Sí |

## Fuentes de trazabilidad
- `git log --oneline --graph` (quién, cuándo, qué cambió).
- Jenkins: historial de builds, consola, *Changes* por build, artefactos `reports/**` con fingerprint.
- `reports/build-info.txt`: build, commit, autor, versiones exactas de dependencias.
- `/opt/securedev/DEPLOYED_COMMIT`: commit actualmente en producción.
- GitHub: Security → Dependabot alerts, Pull Requests cerrados.
- Grafana/Prometheus: series históricas e historial de alertas.
