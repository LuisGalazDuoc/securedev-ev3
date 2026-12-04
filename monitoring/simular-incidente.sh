#!/usr/bin/env bash
# Simula un incidente de seguridad contra PRODUCCION: rafaga de payloads XSS.
# Ejecutar DESDE WINDOWS (Git Bash) o desde otra maquina para que la IP de origen
# sea distinta de la VM:   bash simular-incidente.sh http://192.168.56.101:5000
# (o dentro de la VM:      bash monitoring/simular-incidente.sh http://127.0.0.1:5000)
TARGET="${1:-http://127.0.0.1:5000}"
PAYLOADS=(
  "<script>alert(1)</script>"
  "<img src=x onerror=alert(document.cookie)>"
  "<svg onload=alert(1)>"
  "javascript:alert(1)"
  "<iframe src=javascript:alert(1)>"
)
echo "[*] Atacando $TARGET con ${#PAYLOADS[@]} payloads x 20 rondas"
for i in $(seq 1 20); do
  for p in "${PAYLOADS[@]}"; do
    code=$(curl -s -o /dev/null -w "%{http_code}" -G "$TARGET/" --data-urlencode "input=$p")
    echo "ronda $i  HTTP $code  $p"
  done
  sleep 1
done
echo "[*] Listo. Revisar Grafana (panel 'Intentos XSS') y: journalctl -u securedev | grep XSS"
