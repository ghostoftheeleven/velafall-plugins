#!/bin/bash
set -euo pipefail

# include shared/ufw.sh
ACTION="${ADGUARD_FW_ACTION:-}"
PORTS_CSV="${ADGUARD_FW_PORTS:-}"
STATE_FILE=/opt/dementia-adguard-home/system-state

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi
case "$ACTION" in open|close) ;; *) echo "Ошибка: неизвестная операция фаервола AdGuard Home" >&2; exit 1 ;; esac
[ -f "$STATE_FILE" ] || : > "$STATE_FILE"
chmod 600 "$STATE_FILE" 2>/dev/null || true

state_value() {
  sed -n "s/^$1=//p" "$STATE_FILE" 2>/dev/null | head -n 1 || true
}

set_state() {
  local key="$1" value="$2"
  sed "/^${key}=/d" "$STATE_FILE" > "$STATE_FILE.new" 2>/dev/null || : > "$STATE_FILE.new"
  printf '%s=%s\n' "$key" "$value" >> "$STATE_FILE.new"
  chmod 600 "$STATE_FILE.new"
  mv -f "$STATE_FILE.new" "$STATE_FILE"
}

manage_port() {
  local port="$1" ufw_key="ufw_tls_$1" fw_key="fw_tls_$1"
  if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "Ошибка: некорректный TLS-порт AdGuard Home." >&2
    exit 1
  fi
  if command -v ufw >/dev/null 2>&1; then
    if [ "$ACTION" = open ]; then
      if ! ufw_has_rule "${port}/tcp"; then
        ufw allow "${port}/tcp" >/dev/null
        set_state "$ufw_key" 1
      fi
    elif [ "$(state_value "$ufw_key")" = 1 ]; then
      ufw --force delete allow "${port}/tcp" >/dev/null 2>&1 || true
      set_state "$ufw_key" 0
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$ACTION" = open ]; then
      if ! firewall-cmd --permanent --query-port="${port}/tcp" >/dev/null 2>&1; then
        firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null
        set_state "$fw_key" 1
      fi
    elif [ "$(state_value "$fw_key")" = 1 ]; then
      firewall-cmd --permanent --remove-port="${port}/tcp" >/dev/null 2>&1 || true
      set_state "$fw_key" 0
    fi
  fi
}

IFS=',' read -r -a PORTS <<< "$PORTS_CSV"
for port in "${PORTS[@]}"; do
  [ -n "$port" ] && manage_port "$port"
done
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
printf '%s\n' '---DEMENTIA_ADGUARD_FIREWALL_OK---'
