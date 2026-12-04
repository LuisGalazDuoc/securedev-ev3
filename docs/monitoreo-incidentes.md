# Registro de monitoreo e incidentes – SecureDev (producción)

## Configuración de monitoreo
| Componente | Puerto | Qué mide |
|---|---|---|
| prometheus-flask-exporter (`/metrics`) | 5000 | peticiones por código HTTP, latencia, `xss_attempts_total` |
| node_exporter | 9100 | CPU, RAM, disco, red de la VM |
| Jenkins plugin Prometheus | 8080 `/prometheus/` | resultado y duración de builds |
| Prometheus | 9090 | almacenamiento de series + reglas `alert_rules.yml` |
| Grafana | 3000 | dashboard "SecureDev - Monitoreo de Seguridad" + regla de alerta |

## Actividades de monitoreo realizadas
| Fecha/hora | Actividad | Evidencia (captura) | Observación |
|---|---|---|---|
| `<...>` | Verificación de targets UP en Prometheus | `<n>` | 4/4 UP |
| `<...>` | Importación del dashboard y estado base (tráfico normal) | `<n>` | 0 intentos XSS |
| `<...>` | Simulación de incidente (`simular-incidente.sh`) | `<n>` | pico de `xss_attempts_total` |
| `<...>` | Alerta disparada (Grafana / Prometheus) | `<n>` | Firing |

## Incidente INC-001
| Campo | Detalle |
|---|---|
| Detección | `<hora>` – alerta "IntentoXSSDetectado" / panel Grafana |
| Tipo | Intentos de XSS reflejado (100 peticiones con 5 payloads) |
| Origen | IP `<192.168.56.1>` (de `journalctl -u securedev`) |
| Impacto | Ninguno: la app corregida devolvió los payloads escapados (`&lt;script&gt;`), HTTP 200/400 |
| Contención | `sudo iptables -I INPUT -s <IP> -p tcp --dport 5000 -j REJECT` |
| Verificación | Nuevas peticiones desde la IP → "Connection refused"; contador XSS deja de aumentar |
| Recuperación | Regla retirada tras el análisis (`sudo iptables -D INPUT -s <IP> -p tcp --dport 5000 -j REJECT`) |
| Lecciones | Mantener la alerta, evaluar un WAF/rate-limit (p. ej. nginx + limit_req / fail2ban) |
