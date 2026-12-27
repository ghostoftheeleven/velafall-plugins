#!/bin/bash
set -euo pipefail

# include shared/ufw.sh
umask 077

MODE="${CADDY_MODE:-}"
HTTPS_PORT="${CADDY_HTTPS_PORT:-443}"
HTTP_PORT="${CADDY_HTTP_PORT:-}"
CADDYFILE_B64="${CADDYFILE_B64:-}"
LOG_LINES="${CADDY_LOG_LINES:-160}"
CADDY_DIR=/opt/dementia-caddy
DATA_DIR="$CADDY_DIR/data"
CONFIG_DIR="$CADDY_DIR/config"
CERTS_DIR="$CADDY_DIR/certs"
SITES_DIR="$CADDY_DIR/sites"
CADDYFILE="$CADDY_DIR/Caddyfile"
MARKER="$CADDY_DIR/dementia.env"
STATE_FILE="$CADDY_DIR/firewall-state"
IMAGE=caddy:2.9.1-alpine@sha256:b4e3952384eb9524a887633ce65c752dd7c71314d2c2acf98cd5c715aaa534f0
CONTAINER=dementia-caddy
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=caddy-manager
STATUS_START=---DEMENTIA_CADDY_STATUS---
STATUS_END=---END_DEMENTIA_CADDY_STATUS---

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi

case "$MODE" in
  install|status|config|restart|logs|remove) ;;
  *) echo "Ошибка: неизвестная операция Caddy" >&2; exit 1 ;;
esac

if ! [[ "$HTTPS_PORT" =~ ^[0-9]+$ ]] || [ "$HTTPS_PORT" -lt 1 ] || [ "$HTTPS_PORT" -gt 65535 ]; then
  echo "Ошибка: некорректный HTTPS-порт Caddy." >&2
  exit 1
fi
if [ -n "$HTTP_PORT" ]; then
  if ! [[ "$HTTP_PORT" =~ ^[0-9]+$ ]] || [ "$HTTP_PORT" -lt 1 ] || [ "$HTTP_PORT" -gt 65535 ]; then
    echo "Ошибка: некорректный HTTP-порт Caddy." >&2
    exit 1
  fi
  if [ "$HTTP_PORT" = "$HTTPS_PORT" ]; then
    echo "Ошибка: HTTP- и HTTPS-порты Caddy должны различаться." >&2
    exit 1
  fi
fi

container_exists() { docker container inspect "$1" >/dev/null 2>&1; }
container_managed() {
  [ "$(docker container inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$1" 2>/dev/null || true)" = "$LABEL_VALUE" ]
}
container_running() { [ "$(docker inspect -f "{{.State.Running}}" "$1" 2>/dev/null || true)" = true ]; }
container_has_sites_mount() { [ "$(docker inspect --format "{{range .Mounts}}{{if eq .Destination \"/sites\"}}yes{{end}}{{end}}" "$1" 2>/dev/null || true)" = "yes" ]; }

check_container_name() {
  if container_exists "$CONTAINER" && ! container_managed "$CONTAINER"; then
    echo "Ошибка: контейнер $CONTAINER существует, но не принадлежит панели." >&2
    exit 1
  fi
}

state_value() { sed -n "s/^$1=//p" "$STATE_FILE" 2>/dev/null | head -n 1 || true; }

set_state() {
  local key="$1" value="$2"
  mkdir -p "$CADDY_DIR"
  if [ -f "$STATE_FILE" ]; then sed "/^${key}=/d" "$STATE_FILE" > "$STATE_FILE.new"; else : > "$STATE_FILE.new"; fi
  printf "%s=%s
" "$key" "$value" >> "$STATE_FILE.new"
  chmod 600 "$STATE_FILE.new"
  mv -f "$STATE_FILE.new" "$STATE_FILE"
}

configured_port() {
  local key="$1" fallback="$2" value=""
  if [ -f "$MARKER" ]; then value=$(sed -n "s/^${key}=//p" "$MARKER" 2>/dev/null | head -n 1 || true); fi
  if [[ "$value" =~ ^[0-9]+$ ]]; then printf "%s" "$value"; else printf "%s" "$fallback"; fi
}

write_marker() {
  mkdir -p "$CADDY_DIR"
  {
    printf "%s
" "managed_by=dementia-panel-caddy-manager"
    printf "https_port=%s
" "$HTTPS_PORT"
    printf "http_port=%s
" "$HTTP_PORT"
    printf "installed_at=%s
" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$MARKER.new"
  chmod 600 "$MARKER.new"
  mv -f "$MARKER.new" "$MARKER"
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

open_firewall_port() {
  local port="$1" key="$2"
  [ -n "$port" ] || return 0
  if command -v ufw >/dev/null 2>&1; then
    if ! ufw_has_rule "${port}/tcp"; then
      ufw allow "${port}/tcp" >/dev/null
      set_state "ufw_${key}" "$port"
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewall-cmd --permanent --query-port="${port}/tcp" >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null
      set_state "fw_${key}" "$port"
    fi
    firewall-cmd --reload >/dev/null
  fi
}

close_firewall_port() {
  local key="$1" ufw_port fw_port
  ufw_port=$(state_value "ufw_${key}")
  fw_port=$(state_value "fw_${key}")
  if command -v ufw >/dev/null 2>&1 && [[ "$ufw_port" =~ ^[0-9]+$ ]]; then
    ufw --force delete allow "${ufw_port}/tcp" >/dev/null 2>&1 || true
    set_state "ufw_${key}" ""
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && [[ "$fw_port" =~ ^[0-9]+$ ]]; then
    firewall-cmd --permanent --remove-port="${fw_port}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    set_state "fw_${key}" ""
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

write_new_config() {
  local b64
  b64=$(printf "%s" "$CADDYFILE_B64" | tr -d "[:space:]")
  [ -n "$b64" ] || { echo "Ошибка: пустой Caddyfile." >&2; exit 1; }
  mkdir -p "$CADDY_DIR" "$DATA_DIR" "$CONFIG_DIR" "$CERTS_DIR" "$SITES_DIR"
  chmod 700 "$CADDY_DIR"
  if ! printf "%s" "$b64" | base64 -d > "$CADDYFILE.new"; then
    rm -f "$CADDYFILE.new"
    echo "Ошибка: не удалось декодировать Caddyfile." >&2
    exit 1
  fi
  chmod 600 "$CADDYFILE.new"
}

validate_new_config_with_image() {
  docker run --rm -v "$CADDY_DIR:/etc/caddy:ro" -v "$CERTS_DIR:/certs:ro" -v "$SITES_DIR:/sites:ro" "$IMAGE" caddy validate --config /etc/caddy/Caddyfile.new --adapter caddyfile >/dev/null
}

validate_new_config_in_container() {
  docker exec "$CONTAINER" caddy validate --config /etc/caddy/Caddyfile.new --adapter caddyfile >/dev/null
}

print_status() {
  local container=missing running=false version="" started="" https_actual http_actual
  if container_exists "$CONTAINER"; then
    if container_running "$CONTAINER"; then container=running; running=true; else container=stopped; fi
    started=$(docker inspect -f "{{.State.StartedAt}}" "$CONTAINER" 2>/dev/null || true)
    if [ "$running" = true ]; then version=$(docker exec "$CONTAINER" caddy version 2>/dev/null | awk "{print \$1; exit}" || true); fi
  fi
  https_actual=$(configured_port https_port "$HTTPS_PORT")
  http_actual=$(configured_port http_port "$HTTP_PORT")
  printf "%s
" "$STATUS_START"
  printf "container=%s
" "$container"
  printf "https_port=%s
" "$https_actual"
  printf "http_port=%s
" "$http_actual"
  printf "version=%s
" "$version"
  printf "started_at=%s
" "$started"
  printf "%s
" "$STATUS_END"
}

case "$MODE" in
  install)
    ensure_docker
    check_container_name
    if [ -e "$CADDY_DIR" ] && [ ! -f "$MARKER" ] && [ -n "$(ls -A "$CADDY_DIR" 2>/dev/null || true)" ]; then
      echo "Ошибка: каталог $CADDY_DIR существует, но не принадлежит панели." >&2
      exit 1
    fi
    mkdir -p "$CADDY_DIR" "$DATA_DIR" "$CONFIG_DIR" "$CERTS_DIR" "$SITES_DIR"
    chmod 700 "$CADDY_DIR"
    [ -f "$STATE_FILE" ] || { : > "$STATE_FILE"; chmod 600 "$STATE_FILE"; }
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi
    echo "Загрузка образа Caddy..."
    if command -v timeout >/dev/null 2>&1; then timeout -s TERM -k 30 600 docker pull "$IMAGE"; else docker pull "$IMAGE"; fi
    write_new_config
    if ! validate_new_config_with_image; then
      rm -f "$CADDYFILE.new"
      echo "Ошибка: сгенерированный Caddyfile не прошёл проверку caddy validate." >&2
      exit 1
    fi
    current_https=$(configured_port https_port "$HTTPS_PORT")
    current_http=$(configured_port http_port "$HTTP_PORT")
    write_marker
    if tcp_port_listening "$HTTPS_PORT" && { ! container_running "$CONTAINER" || [ "$HTTPS_PORT" != "$current_https" ]; }; then
      rm -f "$CADDYFILE.new"
      echo "Ошибка: TCP-порт $HTTPS_PORT уже занят на ноде." >&2
      exit 1
    fi
    if [ -n "$HTTP_PORT" ] && tcp_port_listening "$HTTP_PORT" && { ! container_running "$CONTAINER" || [ "$HTTP_PORT" != "$current_http" ]; }; then
      rm -f "$CADDYFILE.new"
      echo "Ошибка: TCP-порт $HTTP_PORT уже занят на ноде." >&2
      exit 1
    fi
    if container_exists "$CONTAINER"; then
      docker stop "$CONTAINER" >/dev/null 2>&1 || true
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    fi
    if tcp_port_listening "$HTTPS_PORT"; then
      rm -f "$CADDYFILE.new"
      echo "Ошибка: TCP-порт $HTTPS_PORT уже занят на ноде." >&2
      exit 1
    fi
    if [ -n "$HTTP_PORT" ] && tcp_port_listening "$HTTP_PORT"; then
      rm -f "$CADDYFILE.new"
      echo "Ошибка: TCP-порт $HTTP_PORT уже занят на ноде." >&2
      exit 1
    fi
    mv -f "$CADDYFILE.new" "$CADDYFILE"
    docker run -d --name "$CONTAINER" \
      --label "$LABEL_KEY=$LABEL_VALUE" \
      --restart unless-stopped \
      --network host \
      -v "$CADDY_DIR:/etc/caddy:ro" \
      -v "$DATA_DIR:/data" \
      -v "$CONFIG_DIR:/config" \
      -v "$CERTS_DIR:/certs:ro" \
      -v "$SITES_DIR:/sites:ro" \
      "$IMAGE" >/dev/null
    sleep 1
    if ! container_running "$CONTAINER"; then
      docker logs --tail 40 "$CONTAINER" >&2 || true
      echo "Ошибка: контейнер Caddy не запустился." >&2
      exit 1
    fi
    close_firewall_port https
    close_firewall_port http
    open_firewall_port "$HTTPS_PORT" https
    [ -n "$HTTP_PORT" ] && open_firewall_port "$HTTP_PORT" http
    echo "---DEMENTIA_CADDY_INSTALLED---"
    ;;

  config)
    ensure_docker
    check_container_name
    if ! container_running "$CONTAINER"; then echo "Ошибка: контейнер Caddy не запущен." >&2; exit 1; fi
    write_new_config
    if grep -q "/sites/" "$CADDYFILE.new" && ! container_has_sites_mount "$CONTAINER"; then
      if ! validate_new_config_with_image; then
        rm -f "$CADDYFILE.new"
        echo "Ошибка: новый Caddyfile не прошёл проверку caddy validate; текущая конфигурация не изменена." >&2
        exit 1
      fi
      cp -a "$CADDYFILE" "$CADDYFILE.rollback" 2>/dev/null || true
      mv -f "$CADDYFILE.new" "$CADDYFILE"
      docker stop "$CONTAINER" >/dev/null 2>&1 || true
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
      docker run -d --name "$CONTAINER" \
        --label "$LABEL_KEY=$LABEL_VALUE" \
        --restart unless-stopped \
        --network host \
        -v "$CADDY_DIR:/etc/caddy:ro" \
        -v "$DATA_DIR:/data" \
        -v "$CONFIG_DIR:/config" \
        -v "$CERTS_DIR:/certs:ro" \
        -v "$SITES_DIR:/sites:ro" \
        "$IMAGE" >/dev/null
      sleep 1
      if ! container_running "$CONTAINER"; then
        if [ -f "$CADDYFILE.rollback" ]; then
          mv -f "$CADDYFILE.rollback" "$CADDYFILE"
          docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
          docker run -d --name "$CONTAINER" \
            --label "$LABEL_KEY=$LABEL_VALUE" \
            --restart unless-stopped \
            --network host \
            -v "$CADDY_DIR:/etc/caddy:ro" \
            -v "$DATA_DIR:/data" \
            -v "$CONFIG_DIR:/config" \
            -v "$CERTS_DIR:/certs:ro" \
            -v "$SITES_DIR:/sites:ro" \
            "$IMAGE" >/dev/null || true
        fi
        echo "Ошибка: не удалось пересоздать контейнер Caddy с томом /sites; прежняя конфигурация восстановлена." >&2
        exit 1
      fi
      rm -f "$CADDYFILE.rollback"
      echo "---DEMENTIA_CADDY_CONFIG_OK---"
      exit 0
    fi
    if ! validate_new_config_in_container; then
      rm -f "$CADDYFILE.new"
      echo "Ошибка: новый Caddyfile не прошёл проверку caddy validate; текущая конфигурация не изменена." >&2
      exit 1
    fi
    cp -a "$CADDYFILE" "$CADDYFILE.rollback" 2>/dev/null || true
    mv -f "$CADDYFILE.new" "$CADDYFILE"
    if ! docker exec "$CONTAINER" caddy reload --config /etc/caddy/Caddyfile; then
      if [ -f "$CADDYFILE.rollback" ]; then
        mv -f "$CADDYFILE.rollback" "$CADDYFILE"
        docker exec "$CONTAINER" caddy reload --config /etc/caddy/Caddyfile >/dev/null 2>&1 || true
      fi
      echo "Ошибка: caddy reload завершился ошибкой; прежняя конфигурация восстановлена." >&2
      exit 1
    fi
    rm -f "$CADDYFILE.rollback"
    echo "---DEMENTIA_CADDY_CONFIG_OK---"
    ;;

  status)
    if command -v docker >/dev/null 2>&1; then print_status; else printf "%s
container=missing
https_port=%s
http_port=%s
version=
started_at=
%s
" "$STATUS_START" "$HTTPS_PORT" "$HTTP_PORT" "$STATUS_END"; fi
    ;;

  restart)
    ensure_docker
    check_container_name
    if ! container_exists "$CONTAINER"; then echo "Ошибка: контейнер Caddy не установлен." >&2; exit 1; fi
    docker restart "$CONTAINER" >/dev/null
    echo "---DEMENTIA_CADDY_RESTARTED---"
    ;;

  logs)
    ensure_docker
    check_container_name
    if ! container_exists "$CONTAINER"; then echo "Ошибка: контейнер Caddy не установлен." >&2; exit 1; fi
    if ! [[ "$LOG_LINES" =~ ^[0-9]+$ ]] || [ "$LOG_LINES" -lt 20 ] || [ "$LOG_LINES" -gt 500 ]; then LOG_LINES=160; fi
    docker logs --tail "$LOG_LINES" "$CONTAINER" 2>&1 || true
    ;;

  remove)
    if command -v docker >/dev/null 2>&1; then
      check_container_name
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    fi
    if [ -f "$STATE_FILE" ]; then
      close_firewall_port https
      close_firewall_port http
    fi
    if [ -e "$CADDY_DIR" ]; then
      if [ ! -f "$MARKER" ]; then
        echo "Ошибка: каталог $CADDY_DIR существует, но не принадлежит панели; удаление отменено." >&2
        exit 1
      fi
      rm -rf "$CADDY_DIR"
    fi
    echo "---DEMENTIA_CADDY_REMOVED---"
    ;;
esac