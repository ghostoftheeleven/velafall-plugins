#!/bin/bash
set -euo pipefail

# include shared/ufw.sh
umask 077

MODE="${ADGUARD_MODE:-}"
WEB_PORT="${ADGUARD_WEB_PORT:-8084}"
WEB_BIND_LOCAL="${ADGUARD_WEB_BIND_LOCAL:-}"
DOH_PORT="${ADGUARD_DOH_PORT:-0}"
DOT_PORT="${ADGUARD_DOT_PORT:-0}"
PROTECTION_TARGET="${ADGUARD_PROTECTION:-}"
ACCESS_JSON_B64="${ADGUARD_ACCESS_JSON_B64:-}"
AGH_DIR=/opt/dementia-adguard-home
CONF_DIR="$AGH_DIR/conf"
WORK_DIR="$AGH_DIR/work"
IMAGE=adguard/adguardhome:v0.107.70@sha256:33e2240c466b2bb1d4fe9d65fd86178160bf6ee8835cf7b50ab3a7c5e39571fe
CONTAINER=dementia-adguard-home
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=adguard-home
MARKER="$AGH_DIR/dementia.env"
SECRET_FILE="$AGH_DIR/admin.secret"
STATE_FILE="$AGH_DIR/system-state"
RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/dementia-adguard-home.conf
STATUS_START='---DEMENTIA_ADGUARD_STATUS---'
STATUS_END='---END_DEMENTIA_ADGUARD_STATUS---'
INSTALL_START='---DEMENTIA_ADGUARD_OK---'
INSTALL_END='---END_DEMENTIA_ADGUARD_OK---'
BACKUP="${CONTAINER}.rollback-$$"
PREVIOUS_RUNNING=0
HAD_PREVIOUS_CONTAINER=0
PRESERVE_DATA=0
INSTALL_ACTIVE=0
REPLACEMENT_STARTED=0
DATA_TOUCHED=0
FIREWALL_TOUCHED=0
RESOLVED_TOUCHED=0

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi

case "$MODE" in
  install|status|protection|access|remove) ;;
  *) echo "Ошибка: неизвестная операция AdGuard Home" >&2; exit 1 ;;
esac

if ! [[ "$WEB_PORT" =~ ^[0-9]+$ ]] || [ "$WEB_PORT" -lt 1024 ] || [ "$WEB_PORT" -gt 65535 ]; then
  echo "Ошибка: некорректный порт веб-интерфейса AdGuard Home." >&2
  exit 1
fi
case "$WEB_BIND_LOCAL" in
  ""|0|1) ;;
  *) echo "Ошибка: ADGUARD_WEB_BIND_LOCAL должен быть 0 или 1." >&2; exit 1 ;;
esac
for tls_port in "$DOH_PORT" "$DOT_PORT"; do
  if ! [[ "$tls_port" =~ ^[0-9]+$ ]] || [ "$tls_port" -lt 0 ] || [ "$tls_port" -gt 65535 ]; then
    echo "Ошибка: порты DoH/DoT должны быть числами от 1 до 65535 или 0 для отключения." >&2
    exit 1
  fi
done
if [ "$DOH_PORT" != 0 ] && { [ "$DOH_PORT" = 53 ] || [ "$DOH_PORT" = "$WEB_PORT" ] || [ "$DOH_PORT" = "$DOT_PORT" ]; }; then
  echo "Ошибка: HTTPS/DoH-порт конфликтует с DNS, веб-портом или DoT." >&2
  exit 1
fi
if [ "$DOT_PORT" != 0 ] && { [ "$DOT_PORT" = 53 ] || [ "$DOT_PORT" = "$WEB_PORT" ]; }; then
  echo "Ошибка: DoT-порт конфликтует с DNS или веб-портом." >&2
  exit 1
fi

container_exists() {
  docker container inspect "$1" >/dev/null 2>&1
}

container_managed() {
  [ "$(docker container inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$1" 2>/dev/null || true)" = "$LABEL_VALUE" ]
}

container_running() {
  [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" = true ]
}

container_ip() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER" 2>/dev/null | head -n 1 || true
}

check_container_name() {
  if container_exists "$CONTAINER" && ! container_managed "$CONTAINER"; then
    echo "Ошибка: контейнер $CONTAINER существует, но не принадлежит панели." >&2
    exit 1
  fi
}

state_value() {
  local value
  value=$(sed -n "s/^$1=//p" "$STATE_FILE" 2>/dev/null | head -n 1 || true)
  printf '%s' "$value"
}

set_state() {
  local key="$1" value="$2"
  if [ -f "$STATE_FILE" ]; then
    sed "/^${key}=/d" "$STATE_FILE" > "$STATE_FILE.new"
  else
    : > "$STATE_FILE.new"
  fi
  printf '%s=%s\n' "$key" "$value" >> "$STATE_FILE.new"
  chmod 600 "$STATE_FILE.new"
  mv -f "$STATE_FILE.new" "$STATE_FILE"
}

configured_web_port() {
  local port=''
  if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' "$MARKER"; then
    port=$(sed -n 's/^web_port=//p' "$MARKER" 2>/dev/null | head -n 1 || true)
  fi
  if [[ "$port" =~ ^[0-9]+$ ]]; then printf '%s' "$port"; else printf '%s' "$WEB_PORT"; fi
}

configured_web_bind_local() {
  local bind_local=''
  if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' "$MARKER"; then
    bind_local=$(sed -n 's/^web_bind_local=//p' "$MARKER" 2>/dev/null | head -n 1 || true)
  fi
  if [ "$bind_local" = 1 ]; then printf '1'; else printf '0'; fi
}

tcp_port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltn 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$") { found=1 } END { exit !found }'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lnt 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$") { found=1 } END { exit !found }'
  else
    echo "Ошибка: для проверки портов нужен ss или netstat." >&2
    return 2
  fi
}

udp_port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -lun 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$") { found=1 } END { exit !found }'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lun 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$") { found=1 } END { exit !found }'
  else
    echo "Ошибка: для проверки портов нужен ss или netstat." >&2
    return 2
  fi
}

port53_non_stub_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltun 2>/dev/null | awk '$5 ~ /:53$/ && $5 !~ /^127\.0\.0\.53(:|%[^:]*):53$/ && $5 !~ /^127\.0\.0\.54(:|%[^:]*):53$/ { found=1 } END { exit !found }'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lntu 2>/dev/null | awk '$4 ~ /:53$/ && $4 != "127.0.0.53:53" && $4 != "127.0.0.54:53" { found=1 } END { exit !found }'
  else
    return 1
  fi
}

port53_stub_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltun 2>/dev/null | awk '$5 ~ /^127\.0\.0\.5[34](:|%[^:]*):53$/ { found=1 } END { exit !found }'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lntu 2>/dev/null | awk '$4 == "127.0.0.53:53" || $4 == "127.0.0.54:53" { found=1 } END { exit !found }'
  else
    return 1
  fi
}

disable_resolved_stub() {
  if ! port53_stub_busy; then
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1 || ! systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    echo "Ошибка: порт 53 на 127.0.0.53 занят, но служба systemd-resolved не найдена." >&2
    exit 1
  fi
  mkdir -p /etc/systemd/resolved.conf.d
  if [ "$(state_value resolved_stub_disabled)" != 1 ]; then
    if [ -L /etc/resolv.conf ]; then
      set_state resolv_type symlink
      set_state resolv_target "$(readlink /etc/resolv.conf)"
    elif [ -f /etc/resolv.conf ]; then
      set_state resolv_type file
      cp -a /etc/resolv.conf "$AGH_DIR/resolv.conf.bak"
      chmod 600 "$AGH_DIR/resolv.conf.bak"
    else
      set_state resolv_type none
    fi
  fi
  printf '[Resolve]\nDNS=1.1.1.1 8.8.8.8\nDNSStubListener=no\n' > "$RESOLVED_DROPIN"
  chmod 644 "$RESOLVED_DROPIN"
  if [ -f /run/systemd/resolve/resolv.conf ]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
  elif grep -q '127\.0\.0\.53' /etc/resolv.conf 2>/dev/null; then
    printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf
  fi
  set_state resolved_stub_disabled 1
  RESOLVED_TOUCHED=1
  systemctl restart systemd-resolved
  for _ in $(seq 1 10); do
    if ! port53_stub_busy; then return 0; fi
    sleep 0.5
  done
  echo "Ошибка: не удалось освободить порт 53 от systemd-resolved." >&2
  exit 1
}

restore_resolved_stub() {
  if [ "$(state_value resolved_stub_disabled)" != 1 ]; then
    return 0
  fi
  rm -f "$RESOLVED_DROPIN"
  local rtype rtarget
  rtype=$(state_value resolv_type)
  rtarget=$(state_value resolv_target)
  if [ "$rtype" = symlink ] && [ -n "$rtarget" ]; then
    ln -sfn "$rtarget" /etc/resolv.conf || true
  elif [ "$rtype" = file ] && [ -f "$AGH_DIR/resolv.conf.bak" ]; then
    cp -a "$AGH_DIR/resolv.conf.bak" /etc/resolv.conf || true
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl restart systemd-resolved >/dev/null 2>&1 || true
  fi
  set_state resolved_stub_disabled 0
}

open_firewall() {
  local web_port="$1" bind_local="${2:-0}"
  if command -v ufw >/dev/null 2>&1; then
    if ! ufw_has_rule '53/tcp'; then
      ufw allow 53/tcp >/dev/null
      set_state ufw_dns_tcp 1
    fi
    if ! ufw_has_rule '53/udp'; then
      ufw allow 53/udp >/dev/null
      set_state ufw_dns_udp 1
    fi
    if [ "$bind_local" != 1 ] && ! ufw_has_rule "${web_port}/tcp"; then
      ufw allow "${web_port}/tcp" >/dev/null
      set_state ufw_web_port "$web_port"
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewall-cmd --permanent --query-port=53/tcp >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port=53/tcp >/dev/null
      set_state fw_dns_tcp 1
    fi
    if ! firewall-cmd --permanent --query-port=53/udp >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port=53/udp >/dev/null
      set_state fw_dns_udp 1
    fi
    if [ "$bind_local" != 1 ] && ! firewall-cmd --permanent --query-port="${web_port}/tcp" >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port="${web_port}/tcp" >/dev/null
      set_state fw_web_port "$web_port"
    fi
    firewall-cmd --reload >/dev/null
  fi
}

close_firewall() {
  local ufw_web fw_web
  ufw_web=$(state_value ufw_web_port)
  fw_web=$(state_value fw_web_port)
  if command -v ufw >/dev/null 2>&1; then
    if [ "$(state_value ufw_dns_tcp)" = 1 ]; then ufw --force delete allow 53/tcp >/dev/null 2>&1 || true; fi
    if [ "$(state_value ufw_dns_udp)" = 1 ]; then ufw --force delete allow 53/udp >/dev/null 2>&1 || true; fi
    if [[ "$ufw_web" =~ ^[0-9]+$ ]]; then ufw --force delete allow "${ufw_web}/tcp" >/dev/null 2>&1 || true; fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$(state_value fw_dns_tcp)" = 1 ]; then firewall-cmd --permanent --remove-port=53/tcp >/dev/null 2>&1 || true; fi
    if [ "$(state_value fw_dns_udp)" = 1 ]; then firewall-cmd --permanent --remove-port=53/udp >/dev/null 2>&1 || true; fi
    if [[ "$fw_web" =~ ^[0-9]+$ ]]; then firewall-cmd --permanent --remove-port="${fw_web}/tcp" >/dev/null 2>&1 || true; fi
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

ensure_docker() {
  if command -v docker >/dev/null 2>&1; then
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    return
  fi
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y </dev/null
    apt-get install -y ca-certificates curl </dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y ca-certificates curl dnf-plugins-core </dev/null >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y ca-certificates curl yum-utils </dev/null >/dev/null 2>&1 || true
  fi
  curl -fsSL https://get.docker.com | sh
  if command -v systemctl >/dev/null 2>&1; then systemctl enable --now docker </dev/null 2>/dev/null || true; fi
  docker info >/dev/null 2>&1 || { echo "Ошибка: Docker установлен, но не запущен." >&2; exit 1; }
}

ensure_curl() {
  if command -v curl >/dev/null 2>&1; then return 0; fi
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y </dev/null >/dev/null
    apt-get install -y curl </dev/null >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl </dev/null >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y curl </dev/null >/dev/null
  fi
  command -v curl >/dev/null 2>&1 || { echo "Ошибка: для настройки AdGuard Home нужен curl." >&2; exit 1; }
}

generate_password() {
  local pass=''
  if command -v openssl >/dev/null 2>&1; then
    pass=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)
  else
    pass=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20 || true)
  fi
  if [ "${#pass}" -lt 16 ]; then
    echo "Ошибка: не удалось сгенерировать пароль администратора." >&2
    exit 1
  fi
  printf '%s' "$pass"
}

api_request() {
  local method="$1" url="$2" body="${3:-}" secret=''
  if [ ! -s "$SECRET_FILE" ]; then return 1; fi
  secret=$(tr -d '\r\n' < "$SECRET_FILE")
  if [ -n "$body" ]; then
    printf 'user = "admin:%s"\n' "$secret" | curl -fsS --max-time 8 -K - -X "$method" -H 'Content-Type: application/json' -d "$body" "$url"
  else
    printf 'user = "admin:%s"\n' "$secret" | curl -fsS --max-time 8 -K - -X "$method" "$url"
  fi
}

apply_access_config() {
  local cur_port="$1" payload='' cip=''
  [ -n "$ACCESS_JSON_B64" ] || return 0
  if ! payload=$(printf '%s' "$ACCESS_JSON_B64" | base64 -d 2>/dev/null) || [ -z "$payload" ]; then
    echo "Ошибка: не удалось декодировать настройки доступа AdGuard Home." >&2
    exit 1
  fi
  cip=$(container_ip)
  if [ -z "$cip" ]; then
    echo "Ошибка: не удалось определить IP контейнера AdGuard Home." >&2
    exit 1
  fi
  for _ in $(seq 1 15); do
    if api_request POST "http://${cip}:${cur_port}/control/access/set" "$payload" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "Ошибка: AdGuard Home отклонил список allowed_clients." >&2
  exit 1
}

close_web_firewall() {
  local ufw_web fw_web reload_firewalld=0
  ufw_web=$(state_value ufw_web_port)
  fw_web=$(state_value fw_web_port)
  if command -v ufw >/dev/null 2>&1; then
    if [[ "$ufw_web" =~ ^[0-9]+$ ]]; then ufw --force delete allow "${ufw_web}/tcp" >/dev/null 2>&1 || true; fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [[ "$fw_web" =~ ^[0-9]+$ ]]; then
      firewall-cmd --permanent --remove-port="${fw_web}/tcp" >/dev/null 2>&1 || true
      reload_firewalld=1
    fi
    if [ "$reload_firewalld" = 1 ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi
  fi
}

restore_previous_container() {
  if container_exists "$BACKUP"; then docker rename "$BACKUP" "$CONTAINER" >/dev/null 2>&1 || true; fi
  if [ "$PREVIOUS_RUNNING" = 1 ] && container_exists "$CONTAINER"; then docker start "$CONTAINER" >/dev/null 2>&1 || true; fi
}

cleanup_install() {
  local result=$?
  trap - EXIT
  if [ "$INSTALL_ACTIVE" = 1 ] && [ "$result" -ne 0 ]; then
    if [ "$REPLACEMENT_STARTED" = 1 ] && container_exists "$CONTAINER" && container_managed "$CONTAINER"; then
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    fi
    restore_previous_container
    if [ "$FIREWALL_TOUCHED" = 1 ] && [ "$HAD_PREVIOUS_CONTAINER" = 0 ]; then close_firewall; fi
    if [ "$RESOLVED_TOUCHED" = 1 ] && [ "$HAD_PREVIOUS_CONTAINER" = 0 ]; then restore_resolved_stub; fi
    if [ "$DATA_TOUCHED" = 1 ] && [ "$PRESERVE_DATA" = 0 ]; then rm -rf "$AGH_DIR"; fi
  fi
  exit "$result"
}

case "$MODE" in
  install)
    if [ -e "$AGH_DIR" ] && { [ ! -f "$MARKER" ] || ! grep -Fxq 'managed_by=dementia-panel-adguard-home' "$MARKER"; }; then
      echo "Ошибка: каталог $AGH_DIR существует, но не принадлежит панели." >&2
      exit 1
    fi
    if command -v docker >/dev/null 2>&1; then check_container_name; fi
    ensure_docker
    ensure_curl
    check_container_name
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi
    echo "Загрузка официального образа AdGuard Home..."
    if command -v timeout >/dev/null 2>&1; then
      timeout -s TERM -k 30 1080 docker pull "$IMAGE"
    else
      docker pull "$IMAGE"
    fi

    if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' "$MARKER" && [ -s "$CONF_DIR/AdGuardHome.yaml" ]; then
      PRESERVE_DATA=1
      WEB_PORT=$(configured_web_port)
    fi
    if [ -z "$WEB_BIND_LOCAL" ]; then WEB_BIND_LOCAL=$(configured_web_bind_local); fi
    if container_exists "$CONTAINER"; then HAD_PREVIOUS_CONTAINER=1; fi
    if container_managed "$CONTAINER" && container_running "$CONTAINER"; then PREVIOUS_RUNNING=1; fi
    INSTALL_ACTIVE=1
    trap cleanup_install EXIT

    if [ "$PREVIOUS_RUNNING" = 1 ]; then docker stop "$CONTAINER" >/dev/null; fi
    if port53_non_stub_busy; then
      echo "Ошибка: порт 53 уже занят другим сервисом на ноде." >&2
      exit 1
    fi
    if tcp_port_listening "$WEB_PORT"; then
      echo "Ошибка: TCP-порт $WEB_PORT уже занят на ноде." >&2
      exit 1
    fi
    if [ "$DOH_PORT" != 0 ] && tcp_port_listening "$DOH_PORT"; then
      echo "Ошибка: TCP-порт $DOH_PORT для HTTPS/DoH уже занят на ноде." >&2
      exit 1
    fi
    if [ "$DOT_PORT" != 0 ] && tcp_port_listening "$DOT_PORT"; then
      echo "Ошибка: TCP-порт $DOT_PORT для DoT уже занят на ноде." >&2
      exit 1
    fi

    if container_exists "$CONTAINER"; then docker rename "$CONTAINER" "$BACKUP" >/dev/null; fi
    REPLACEMENT_STARTED=1

    DATA_TOUCHED=1
    mkdir -p "$CONF_DIR" "$WORK_DIR"
    chmod 700 "$AGH_DIR"
    [ -f "$STATE_FILE" ] || : > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    disable_resolved_stub
    if tcp_port_listening 53 || udp_port_listening 53; then
      echo "Ошибка: порт 53 остаётся занят на ноде." >&2
      exit 1
    fi

    printf 'managed_by=dementia-panel-adguard-home\nimage=%s\nweb_port=%s\nweb_bind_local=%s\ndoh_port=%s\ndot_port=%s\n' "$IMAGE" "$WEB_PORT" "$WEB_BIND_LOCAL" "$DOH_PORT" "$DOT_PORT" > "$MARKER.new"
    chmod 600 "$MARKER.new"
    mv -f "$MARKER.new" "$MARKER"

    FIREWALL_TOUCHED=1
    open_firewall "$WEB_PORT" "$WEB_BIND_LOCAL"

    WEB_PUBLISH_ARGS=(-p "${WEB_PORT}:${WEB_PORT}/tcp")
    if [ "$WEB_BIND_LOCAL" = 1 ]; then
      WEB_PUBLISH_ARGS=(-p "127.0.0.1:${WEB_PORT}:${WEB_PORT}/tcp")
    fi
    TLS_PUBLISH_ARGS=()
    if [ "$DOH_PORT" != 0 ]; then TLS_PUBLISH_ARGS+=(-p "${DOH_PORT}:${DOH_PORT}/tcp"); fi
    if [ "$DOT_PORT" != 0 ]; then TLS_PUBLISH_ARGS+=(-p "${DOT_PORT}:${DOT_PORT}/tcp"); fi

    docker run -d --name "$CONTAINER" \
      --label "$LABEL_KEY=$LABEL_VALUE" \
      --restart unless-stopped \
      -p 53:53/tcp -p 53:53/udp \
      "${WEB_PUBLISH_ARGS[@]}" \
      "${TLS_PUBLISH_ARGS[@]}" \
      -v "$WORK_DIR:/opt/adguardhome/work" \
      -v "$CONF_DIR:/opt/adguardhome/conf" \
      "$IMAGE" >/dev/null

    CREATED_PASS=''
    if [ "$PRESERVE_DATA" = 0 ]; then
      CREATED_PASS=$(generate_password)
      printf '%s\n' "$CREATED_PASS" > "$SECRET_FILE"
      chmod 600 "$SECRET_FILE"
      SETUP_OK=0
      for _ in $(seq 1 30); do
        CIP=$(container_ip)
        if [ -n "$CIP" ] && curl -fsS --max-time 3 "http://${CIP}:3000/control/install/get_addresses" >/dev/null 2>&1; then
          PAYLOAD=$(printf '{"web":{"ip":"0.0.0.0","port":%s,"status":"","can_autofix":false},"dns":{"ip":"0.0.0.0","port":53,"status":"","can_autofix":false},"username":"admin","password":"%s"}' "$WEB_PORT" "$CREATED_PASS")
          if printf '%s' "$PAYLOAD" | curl -fsS --max-time 15 -X POST -H 'Content-Type: application/json' --data-binary @- "http://${CIP}:3000/control/install/configure" >/dev/null 2>&1; then
            SETUP_OK=1
            break
          fi
        fi
        sleep 1
      done
      if [ "$SETUP_OK" != 1 ]; then
        echo "Ошибка: не удалось выполнить первичную настройку AdGuard Home." >&2
        docker logs --tail 30 "$CONTAINER" >&2 || true
        exit 1
      fi
    fi

    READY=0
    for _ in $(seq 1 30); do
      CIP=$(container_ip)
      if container_running "$CONTAINER" && [ -n "$CIP" ] && tcp_port_listening 53 && udp_port_listening 53 && tcp_port_listening "$WEB_PORT"; then
        if curl -fsS --max-time 3 -o /dev/null "http://${CIP}:${WEB_PORT}/login.html" 2>/dev/null || api_request GET "http://${CIP}:${WEB_PORT}/control/status" >/dev/null 2>&1; then
          READY=1
          break
        fi
      fi
      sleep 1
    done
    if [ "$READY" != 1 ]; then
      echo "Ошибка: AdGuard Home не запустился или не слушает нужные порты." >&2
      docker logs --tail 30 "$CONTAINER" >&2 || true
      exit 1
    fi

    apply_access_config "$WEB_PORT"

    if [ "$WEB_BIND_LOCAL" = 1 ]; then close_web_firewall; fi

    if container_exists "$BACKUP"; then docker rm "$BACKUP" >/dev/null; fi
    INSTALL_ACTIVE=0
    printf '%s\n' "$INSTALL_START"
    printf 'web_port=%s\n' "$WEB_PORT"
    printf 'web_bind_local=%s\n' "$WEB_BIND_LOCAL"
    printf 'username=admin\n'
    if [ -n "$CREATED_PASS" ]; then
      printf 'password=%s\n' "$CREATED_PASS"
    elif [ -s "$SECRET_FILE" ]; then
      printf 'password=%s\n' "$(tr -d '\r\n' < "$SECRET_FILE")"
    else
      printf 'password=-\n'
    fi
    printf '%s\n' "$INSTALL_END"
    ;;
  status)
    if ! command -v docker >/dev/null 2>&1; then
      printf '%s\n' "$STATUS_START" 'container=missing' "web_port=$(configured_web_port)" 'status_json=' 'stats_json=' "$STATUS_END"
      exit 0
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_name
    CUR_PORT=$(configured_web_port)
    CUR_BIND_LOCAL=$(configured_web_bind_local)
    if container_managed "$CONTAINER"; then
      if container_running "$CONTAINER"; then state=running; else state=stopped; fi
    else
      state=missing
    fi
    STATUS_JSON=''
    STATS_JSON=''
    ACCESS_JSON=''
    if [ "$state" = running ] && command -v curl >/dev/null 2>&1; then
      CIP=$(container_ip)
      if [ -n "$CIP" ]; then
        STATUS_JSON=$(api_request GET "http://${CIP}:${CUR_PORT}/control/status" 2>/dev/null | tr -d '\r\n' || true)
        STATS_JSON=$(api_request GET "http://${CIP}:${CUR_PORT}/control/stats" 2>/dev/null | tr -d '\r\n' || true)
        ACCESS_JSON=$(api_request GET "http://${CIP}:${CUR_PORT}/control/access/list" 2>/dev/null | tr -d '\r\n' || true)
      fi
    fi
    printf '%s\n' "$STATUS_START"
    printf 'container=%s\n' "$state"
    printf 'web_port=%s\n' "$CUR_PORT"
    printf 'web_bind_local=%s\n' "$CUR_BIND_LOCAL"
    printf 'status_json=%s\n' "$STATUS_JSON"
    printf 'stats_json=%s\n' "$STATS_JSON"
    printf 'access_json=%s\n' "$ACCESS_JSON"
    printf '%s\n' "$STATUS_END"
    ;;
  protection)
    if [ "$PROTECTION_TARGET" != true ] && [ "$PROTECTION_TARGET" != false ]; then
      echo "Ошибка: укажите true или false для состояния защиты." >&2
      exit 1
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_name
    if ! container_managed "$CONTAINER" || ! container_running "$CONTAINER"; then
      echo "Ошибка: контейнер AdGuard Home не запущен." >&2
      exit 1
    fi
    CUR_PORT=$(configured_web_port)
    CIP=$(container_ip)
    [ -n "$CIP" ] || { echo "Ошибка: не удалось определить IP контейнера AdGuard Home." >&2; exit 1; }
    if ! api_request POST "http://${CIP}:${CUR_PORT}/control/protection" "{\"enabled\":${PROTECTION_TARGET}}" >/dev/null 2>&1; then
      api_request POST "http://${CIP}:${CUR_PORT}/control/dns_config" "{\"protection_enabled\":${PROTECTION_TARGET}}" >/dev/null
    fi
    printf '%s\n' '---DEMENTIA_ADGUARD_PROTECTION_OK---'
    ;;
  access)
    if [ -z "$ACCESS_JSON_B64" ]; then
      echo "Ошибка: не переданы настройки доступа AdGuard Home." >&2
      exit 1
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_name
    if ! container_managed "$CONTAINER" || ! container_running "$CONTAINER"; then
      echo "Ошибка: контейнер AdGuard Home не запущен." >&2
      exit 1
    fi
    CUR_PORT=$(configured_web_port)
    apply_access_config "$CUR_PORT"
    printf '%s\n' '---DEMENTIA_ADGUARD_ACCESS_OK---'
    ;;
  remove)
    if command -v docker >/dev/null 2>&1; then
      docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
      check_container_name
      if container_managed "$CONTAINER"; then docker rm -f "$CONTAINER" >/dev/null; fi
    fi
    if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-adguard-home' "$MARKER"; then
      close_firewall
      restore_resolved_stub
      rm -rf "$AGH_DIR"
    fi
    printf '%s\n' '---DEMENTIA_ADGUARD_REMOVED---'
    ;;
esac
