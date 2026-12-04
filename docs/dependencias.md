# Registro de gestión de dependencias – SecureDev

## Política
1. Las dependencias se gestionan con **pipenv**: `Pipfile` declara las dependencias directas con versión exacta (`==`) y `Pipfile.lock` fija **todas** (incluidas las transitivas) con sus **hashes SHA-256** (reproducibilidad e integridad).
2. El pipeline instala con `pipenv install --deploy`: si `Pipfile.lock` no coincide con `Pipfile`, el build falla.
3. Dependabot (`.github/dependabot.yml`) revisa semanalmente y abre PR agrupados que actualizan `Pipfile` y `Pipfile.lock` (security y version updates).
4. Ningún PR de dependencias se integra sin que el pipeline de Jenkins pase: Test + Analyze + Dependency Management + Security Test.
5. La etapa **Dependency Management** genera en cada build: `pipenv-verify.txt`, `dependency-graph.txt` (árbol de dependencias), `dependencies-outdated.txt` (paquetes desactualizados) y `pip-audit.json/md` (vulnerabilidades, base OSV/PyPI Advisory). Si pip-audit encuentra vulnerabilidades, el build queda UNSTABLE y no se despliega (alerta).
6. Severidad Alta/Crítica: actualizar en ≤ 7 días; Media: ≤ 30 días; Baja: próximo ciclo.

## Historial de actualizaciones
| Fecha | Origen (alerta/PR) | Paquete | De | A | CVE corregidos | Build verificación | Resultado |
|---|---|---|---|---|---|---|---|
| `<fecha>` | Dependabot PR #`<n>` | Werkzeug | 3.0.0 | `<v>` | `<ids>` | #`<n>` | pip-audit 0, tests OK |
| `<fecha>` | Dependabot PR #`<n>` | Jinja2 | 3.1.2 | `<v>` | `<ids>` | #`<n>` | |
| `<fecha>` | Dependabot PR #`<n>` | gunicorn | 21.2.0 | `<v>` | `<ids>` | #`<n>` | |
| `<fecha>` | Dependabot PR #`<n>` | Flask | 3.0.0 | `<v>` | — (versión) | #`<n>` | |

## ¿Cómo se aseguró que la actualización no introduce nuevas vulnerabilidades?
- Antes del merge, en la VM: `gh pr checkout <N>` → `pipenv install --dev --deploy` → `pipenv requirements --hash` + pip-audit: `No known vulnerabilities found` → `pipenv run pytest` sin fallos.
- Después del merge, el build #`<n>` repite todo automáticamente (etapa Dependency Management sin hallazgos).
- Las pruebas unitarias y el escaneo ZAP siguen pasando (sin regresiones funcionales ni de seguridad).
- Revisión del changelog de cada paquete (cambios incompatibles, p. ej. gunicorn 21→2x).
- Alertas de Dependabot pasan a estado **Closed/Fixed** en GitHub → Security → Dependabot.
