# Matriz de trazabilidad DevSecOps – SecureDev

## Requisito → actividad → evidencia
| ID | Requisito (instrucciones EV3) | Etapa SDLC | Etapa del pipeline / herramienta | Commit | Build Jenkins | Artefacto / evidencia | Estado |
|---|---|---|---|---|---|---|---|
| T1.1 | Pipeline CI/CD con construcción, pruebas y despliegue | Integración / Despliegue | `Jenkinsfile`: Build → Test → Analyze → Dependency Management → Security Test → Generate Documentation → Version Control → Deploy | `<hash>` | #1.. | Stage View, consola | ✔ |
| T1.2 | Revisiones continuas sobre código vulnerable | Codificación / Pruebas | **Test** (pytest), **Analyze** (Bandit + Semgrep) en cada commit | `<hash1>` | #`<n>` | `pytest.xml`, `semgrep.json`, `bandit.html` | ✔ |
| T1.3 | Corregir vulnerabilidades | Codificación | `parches/app.py` → `app/app.py` | `<hash2>` | #`<m>` | diff, build sin hallazgos de código | ✔ |
| T1.4 | Documentar revisiones y correcciones | Documentación | `docs/informe-vulnerabilidades.md` | `<hash>` | — | informe | ✔ |
| T2.1 | Integrar OWASP ZAP en Jenkins | Pruebas (DAST) | **Security Test** (staging :5001 + ZAP) | `<hash>` | #`<n>` | `zap-report.html/json` | ✔ |
| T2.2 | Ejecutar pruebas y documentar resultados | Pruebas | Comparación ZAP antes/después | — | #`<n>` / #`<m>` | reporte ZAP, tabla | ✔ |
| T3.1 | Configurar Grafana | Operación | Prometheus + Grafana + dashboard | — | — | captura dashboard | ✔ |
| T3.2 | Monitorear en tiempo real | Operación | alertas + simulación de incidente | — | — | captura alerta | ✔ |
| T3.3 | Documentar monitoreo e incidentes | Operación | `docs/monitoreo-incidentes.md` | — | — | INC-001 | ✔ |
| T4.1 | Gestión de dependencias con Dependabot | Mantenimiento | `.github/dependabot.yml` + **pipenv** (`Pipfile`/`Pipfile.lock`) + **Dependency Management** | `<hash>` | — | alertas/PR GitHub, `dependency-graph.txt` | ✔ |
| T4.2 | Actualizar dependencias sin nuevas vulnerabilidades | Mantenimiento | merge PR Dependabot + `pipenv verify` + pip-audit | `<hash3>` | #`<k>` | `pip-audit.json` vacío | ✔ |
| T4.3 | Documentar gestión de dependencias | Documentación | `docs/dependencias.md` | — | — | registro | ✔ |
| T5.1 | Documentación y trazabilidad del pipeline | Todas | **Generate Documentation** (Doxygen) + **Version Control** (rama `docs`) + esta matriz + `build-info.txt` | — | todos | artefactos, rama `docs`, reporte Doxygen | ✔ |

## Historial de builds (completar desde Jenkins → Build History)
| Build | Fecha | Commit | Cambio | Test | Analyze | Dependency Mgmt (pip-audit) | Security Test (ZAP High) | Resultado | Desplegado | Docs (rama `docs`) |
|---|---|---|---|---|---|---|---|---|---|---|
| #1 | `<...>` | `<hash1>` | Versión vulnerable (pipeline con etapas del curso) | 1 fallo | Semgrep 1 / Bandit 1 | `<N>` vulns | 1 | UNSTABLE | No | ✔ |
| #2 | `<...>` | `<hash2>` | Fix XSS + cabeceras | OK | 0 / 0 | `<N>` vulns | 0 | UNSTABLE | No | ✔ |
| #3 | `<...>` | `<hash3>` | Merge PR Dependabot (Pipfile/Pipfile.lock) | OK | 0 / 0 | 0 | 0 | SUCCESS | Sí | ✔ |

## Equivalencia de herramientas (guías del curso → implementación en Kali)
| Guía | Herramienta de la guía | Herramienta usada | Justificación |
|---|---|---|---|
| 3.1.2 – 3.5.2 | Docker | VM Kali Linux (VirtualBox) + servicios systemd | Requisito del entorno de ejecución; systemd endurecido aísla la app como lo haría un contenedor |
| 3.1.2 | Jenkins + Git + Jenkinsfile | Jenkins + Git + Jenkinsfile | Igual |
| 3.2.2 | SonarQube (análisis estático) | Bandit + Semgrep (etapa *Analyze*) | Misma función (SAST); Semgrep detecta el XSS por análisis de flujo de datos |
| 3.2.2 | OWASP Dependency-Check | pip-audit (etapa *Dependency Management*) | Misma función (SCA) sobre las dependencias Python |
| 3.2.2 | OWASP ZAP | OWASP ZAP (etapa *Security Test*) | Igual |
| 3.3.2 | pipenv + Pipfile | pipenv + Pipfile + Pipfile.lock | Igual |
| 3.4.2 | Doxygen + etapa Version Control | Doxygen + rama `docs` del repositorio | Igual |
| 3.5.2 | Prometheus + Grafana (+ ELK) | Prometheus + Grafana (+ journalctl para logs) | La EV3 exige Grafana; ELK no se incluye |

## Fuentes de trazabilidad
- `git log --oneline --graph --all` (quién, cuándo, qué cambió, incluida la rama `docs`).
- Jenkins: historial de builds, consola, *Changes* por build, artefactos `reports/**` con fingerprint.
- `reports/build-info.txt`: build, commit, autor, versiones exactas de dependencias y rama `docs` publicada.
- `reports/dependency-graph.txt`, `dependencies-outdated.txt`, `pipenv-verify.txt`: estado de las dependencias en cada build.
- Rama `docs` en GitHub: un commit de documentación por build (`docs: Doxygen build #N (commit X)`).
- `/opt/securedev/DEPLOYED_COMMIT`: commit actualmente en producción.
- GitHub: Security → Dependabot alerts, Pull Requests cerrados.
- Grafana/Prometheus: series históricas e historial de alertas.
