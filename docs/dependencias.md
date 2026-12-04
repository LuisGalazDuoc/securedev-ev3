# Registro de gestión de dependencias – SecureDev

## Política
1. Todas las dependencias se fijan con versión exacta (`==`) en `requirements.txt` (reproducibilidad).
2. Dependabot (`.github/dependabot.yml`) revisa semanalmente y abre PR agrupados (security y version updates).
3. Ningún PR de dependencias se integra sin que el pipeline de Jenkins pase: pytest + Semgrep + pip-audit + ZAP.
4. pip-audit en cada build actúa como segunda fuente (base OSV/PyPI Advisory) y como puerta de seguridad.
5. Severidad Alta/Crítica: actualizar en ≤ 7 días; Media: ≤ 30 días; Baja: próximo ciclo.

## Historial de actualizaciones
| Fecha | Origen (alerta/PR) | Paquete | De | A | CVE corregidos | Build verificación | Resultado |
|---|---|---|---|---|---|---|---|
| `<fecha>` | Dependabot PR #`<n>` | Werkzeug | 3.0.0 | `<v>` | `<ids>` | #`<n>` | pip-audit 0, tests OK |
| `<fecha>` | Dependabot PR #`<n>` | Jinja2 | 3.1.2 | `<v>` | `<ids>` | #`<n>` | |
| `<fecha>` | Dependabot PR #`<n>` | gunicorn | 21.2.0 | `<v>` | `<ids>` | #`<n>` | |
| `<fecha>` | Dependabot PR #`<n>` | Flask | 3.0.0 | `<v>` | — (versión) | #`<n>` | |

## ¿Cómo se aseguró que la actualización no introduce nuevas vulnerabilidades?
- pip-audit sobre el `requirements.txt` del PR: `No known vulnerabilities found` (captura build #`<n>`).
- Las pruebas unitarias y el escaneo ZAP siguen pasando (sin regresiones funcionales ni de seguridad).
- Revisión del changelog de cada paquete (cambios incompatibles, p. ej. gunicorn 21→2x).
- Alertas de Dependabot pasan a estado **Closed/Fixed** en GitHub → Security → Dependabot.
