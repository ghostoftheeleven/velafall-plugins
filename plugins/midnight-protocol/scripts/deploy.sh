#!/bin/bash
set -euo pipefail

# include shared/ufw.sh
umask 077

MODE="${MP_MODE:-}"
WEB_PORT="${MP_WEB_PORT:-8091}"
TOKEN="${MP_TOKEN:-}"
REQUIRE_TOKEN="${MP_REQUIRE_TOKEN:-1}"
WEB_BIND_LOCAL="${MP_WEB_BIND_LOCAL:-1}"
VT_API_KEY="${MP_VT_API_KEY:-}"
HTTPS_DOMAIN="${MP_HTTPS_DOMAIN:-}"
HTTPS_MODE="${MP_HTTPS_MODE:-alpn}"
HTTPS_PORT_REQ="${MP_HTTPS_PORT:-auto}"
CERT_B64="${MP_CERT_B64:-}"
KEY_B64="${MP_KEY_B64:-}"
EXCLUDE_PORTS="${MP_EXCLUDE_PORTS:-}"
MP_DIR=/opt/dementia-midnight-protocol
IMAGE=ghcr.io/ghostoftheeleven/midnight-protocol:2.0.6
CADDY_IMAGE=caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
CONTAINER=dementia-midnight-protocol
LEGACY_DIR=/opt/velafall-plugins/midnight-protocol
CADDY_CONTAINER=dementia-midnight-caddy
NETWORK=dementia-midnight-net
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=midnight-protocol
MARKER="$MP_DIR/dementia.env"
STATE_FILE="$MP_DIR/system-state"
CADDYFILE="$MP_DIR/Caddyfile"
STATUS_START='---DEMENTIA_MIDNIGHT_STATUS---'
STATUS_END='---END_DEMENTIA_MIDNIGHT_STATUS---'
INSTALL_START='---DEMENTIA_MIDNIGHT_OK---'
INSTALL_END='---END_DEMENTIA_MIDNIGHT_OK---'
HTTPS_ON_START='---DEMENTIA_MIDNIGHT_HTTPS_ON---'
HTTPS_ON_END='---END_DEMENTIA_MIDNIGHT_HTTPS_ON---'

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi

case "$MODE" in
  install|restart|update|set_auth|enable_https|renew_cert|disable_https|status|remove) ;;
  *) echo "Ошибка: неизвестная операция Midnight Protocol" >&2; exit 1 ;;
esac

if [ "$REQUIRE_TOKEN" != 0 ] && [ "$REQUIRE_TOKEN" != 1 ]; then
  echo "Ошибка: некорректный режим авторизации (ожидается 0 или 1)." >&2
  exit 1
fi

if [ "$HTTPS_MODE" != dns ] && [ "$HTTPS_MODE" != alpn ]; then
  echo "Ошибка: некорректный режим HTTPS (ожидается dns или alpn)." >&2
  exit 1
fi

if ! [[ "$WEB_PORT" =~ ^[0-9]+$ ]] || [ "$WEB_PORT" -lt 1024 ] || [ "$WEB_PORT" -gt 65535 ]; then
  echo "Ошибка: некорректный веб-порт Midnight Protocol." >&2
  exit 1
fi

if [ "$REQUIRE_TOKEN" = 1 ] && [ -z "$TOKEN" ] && [ "$MODE" != remove ] && [ "$MODE" != status ] && [ "$MODE" != renew_cert ]; then
  echo "Ошибка: не передан токен доступа Midnight Protocol." >&2
  exit 1
fi

validate_domain() {
  [[ "$1" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]
}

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
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1" 2>/dev/null | head -n 1 || true
}

check_container_name() {
  if container_exists "$CONTAINER" && ! container_managed "$CONTAINER"; then
    echo "Ошибка: контейнер $CONTAINER существует, но не принадлежит панели." >&2
    exit 1
  fi
  if container_exists "$CADDY_CONTAINER" && ! container_managed "$CADDY_CONTAINER"; then
    echo "Ошибка: контейнер $CADDY_CONTAINER существует, но не принадлежит панели." >&2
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
  mkdir -p "$MP_DIR"
  if [ -f "$STATE_FILE" ]; then
    sed "/^${key}=/d" "$STATE_FILE" > "$STATE_FILE.new"
  else
    : > "$STATE_FILE.new"
  fi
  printf '%s=%s\n' "$key" "$value" >> "$STATE_FILE.new"
  chmod 600 "$STATE_FILE.new"
  mv -f "$STATE_FILE.new" "$STATE_FILE"
}

marker_value() {
  local value
  value=$(sed -n "s/^$1=//p" "$MARKER" 2>/dev/null | head -n 1 || true)
  printf '%s' "$value"
}

marker_present() {
  [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-midnight-protocol' "$MARKER"
}

configured_web_port() {
  local port=''
  if marker_present; then
    port=$(marker_value web_port)
  fi
  if [[ "$port" =~ ^[0-9]+$ ]]; then printf '%s' "$port"; else printf '%s' "$WEB_PORT"; fi
}

configured_web_bind_local() {
  local bind_local=''
  if marker_present; then
    bind_local=$(marker_value web_bind_local)
  fi
  if [ "$bind_local" = 0 ]; then printf '0'; elif [ "$bind_local" = 1 ]; then printf '1'; else printf '%s' "$WEB_BIND_LOCAL"; fi
}

write_marker() {
  local https_enabled="$1" https_domain="$2" web_port="$3" https_mode="${4:-alpn}" https_port="${5:-443}"
  mkdir -p "$MP_DIR"
  printf 'managed_by=dementia-panel-midnight-protocol\nweb_port=%s\nweb_bind_local=%s\nhttps_enabled=%s\nhttps_domain=%s\nhttps_mode=%s\nhttps_port=%s\n' \
    "$web_port" "$WEB_BIND_LOCAL" "$https_enabled" "$https_domain" "$https_mode" "$https_port" > "$MARKER.new"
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
  if ! command -v ufw >/dev/null 2>&1 && ! { command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; } && command -v iptables >/dev/null 2>&1; then
    if ! iptables -C INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1; then
      iptables -I INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1 || true
      set_state "ipt_${key}" "$port"
    fi
  fi
}

close_firewall_port() {
  local key="$1" ufw_port fw_port ipt_port
  ufw_port=$(state_value "ufw_${key}")
  fw_port=$(state_value "fw_${key}")
  ipt_port=$(state_value "ipt_${key}")
  if command -v ufw >/dev/null 2>&1 && [[ "$ufw_port" =~ ^[0-9]+$ ]]; then
    ufw --force delete allow "${ufw_port}/tcp" >/dev/null 2>&1 || true
    set_state "ufw_${key}" ''
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && [[ "$fw_port" =~ ^[0-9]+$ ]]; then
    firewall-cmd --permanent --remove-port="${fw_port}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    set_state "fw_${key}" ''
  fi
  if command -v iptables >/dev/null 2>&1 && [[ "$ipt_port" =~ ^[0-9]+$ ]]; then
    iptables -D INPUT -p tcp --dport "$ipt_port" -j ACCEPT >/dev/null 2>&1 || true
    set_state "ipt_${key}" ''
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

app_healthy() {
  local cip
  cip=$(container_ip "$CONTAINER")
  if [ -n "$cip" ] && curl -fsS --max-time 4 -o /dev/null "http://${cip}:8091/health" 2>/dev/null; then
    return 0
  fi
  if curl -fsS --max-time 4 -o /dev/null "http://127.0.0.1:${WEB_PORT}/health" 2>/dev/null; then
    return 0
  fi
  return 1
}

remove_legacy() {
  local legacy_id
  for legacy_id in dementia-plg-midnight-protocol dementia-plugin-midnight-protocol; do
    if container_exists "$legacy_id"; then
      docker rm -f "$legacy_id" >/dev/null 2>&1 || true
    fi
  done
  for legacy_id in $(docker ps -aq --filter label=dementia.plugin=midnight-protocol 2>/dev/null || true); do
    docker rm -f "$legacy_id" >/dev/null 2>&1 || true
  done
  if [ -d "$LEGACY_DIR" ]; then
    rm -rf "$LEGACY_DIR"
  fi
}

remove_legacy_acme() {
  if container_exists dementia-midnight-acme; then
    docker rm -f dementia-midnight-acme >/dev/null 2>&1 || true
  fi
  rm -rf "$MP_DIR/acme"
  rm -f /tmp/acme-debug.log
}

write_secret_files() {
  local effective_token=''
  if [ "$REQUIRE_TOKEN" = 1 ]; then effective_token="$TOKEN"; fi
  mkdir -p "$MP_DIR/secrets"
  chmod 711 "$MP_DIR"
  chmod 750 "$MP_DIR/secrets"
  chown root:65534 "$MP_DIR/secrets" 2>/dev/null || true
  printf '%s' "$effective_token" > "$MP_DIR/secrets/access_token.new"
  chown 65534:65534 "$MP_DIR/secrets/access_token.new" 2>/dev/null || true
  chmod 400 "$MP_DIR/secrets/access_token.new"
  mv -f "$MP_DIR/secrets/access_token.new" "$MP_DIR/secrets/access_token"
  if [ -n "$VT_API_KEY" ]; then
    printf '%s' "$VT_API_KEY" > "$MP_DIR/secrets/vt_api_key.new"
    chown 65534:65534 "$MP_DIR/secrets/vt_api_key.new" 2>/dev/null || true
    chmod 400 "$MP_DIR/secrets/vt_api_key.new"
    mv -f "$MP_DIR/secrets/vt_api_key.new" "$MP_DIR/secrets/vt_api_key"
  else
    rm -f "$MP_DIR/secrets/vt_api_key"
  fi
}

run_app_http() {
  write_secret_files
  local port_spec="127.0.0.1:${WEB_PORT}:8091/tcp"
  if [ "$WEB_BIND_LOCAL" = 0 ]; then port_spec="${WEB_PORT}:8091/tcp"; fi
  local vt_args=()
  if [ -f "$MP_DIR/secrets/vt_api_key" ]; then vt_args=(-e VT_API_KEY_FILE=/run/mp-secrets/vt_api_key); fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$CONTAINER" \
    --label "$LABEL_KEY=$LABEL_VALUE" \
    --restart unless-stopped \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --memory 512m \
    --pids-limit 128 \
    --tmpfs /tmp:rw,noexec,nosuid,size=128m \
    -v "$MP_DIR/secrets:/run/mp-secrets:ro" \
    -e PORT=8091 \
    -e ACCESS_TOKEN_FILE=/run/mp-secrets/access_token \
    "${vt_args[@]+"${vt_args[@]}"}" \
    -p "$port_spec" \
    "$IMAGE" >/dev/null
}

run_app_internal() {
  write_secret_files
  local vt_args=()
  if [ -f "$MP_DIR/secrets/vt_api_key" ]; then vt_args=(-e VT_API_KEY_FILE=/run/mp-secrets/vt_api_key); fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$CONTAINER" \
    --label "$LABEL_KEY=$LABEL_VALUE" \
    --restart unless-stopped \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --memory 512m \
    --pids-limit 128 \
    --tmpfs /tmp:rw,noexec,nosuid,size=128m \
    --network "$NETWORK" \
    -v "$MP_DIR/secrets:/run/mp-secrets:ro" \
    -e PORT=8091 \
    -e ACCESS_TOKEN_FILE=/run/mp-secrets/access_token \
    "${vt_args[@]+"${vt_args[@]}"}" \
    "$IMAGE" >/dev/null
}

write_caddyfile_alpn() {
  printf '{\n    auto_https disable_redirects\n}\n%s {\n    encode zstd gzip\n    header {\n        Strict-Transport-Security "max-age=31536000; includeSubDomains"\n    }\n    reverse_proxy dementia-midnight-protocol:8091\n}\n' "$HTTPS_DOMAIN" > "$CADDYFILE.new"
  chmod 600 "$CADDYFILE.new"
  mv -f "$CADDYFILE.new" "$CADDYFILE"
}

write_caddyfile_dns() {
  local https_port="$1"
  printf '{\n    auto_https off\n}\nhttps://%s:%s {\n    tls /certs/fullchain.pem /certs/privkey.pem\n    encode zstd gzip\n    header {\n        Strict-Transport-Security "max-age=31536000; includeSubDomains"\n    }\n    reverse_proxy dementia-midnight-protocol:8091\n}\n' "$HTTPS_DOMAIN" "$https_port" > "$CADDYFILE.new"
  chmod 600 "$CADDYFILE.new"
  mv -f "$CADDYFILE.new" "$CADDYFILE"
}

write_dns_certs() {
  if [ -z "$CERT_B64" ] || [ -z "$KEY_B64" ]; then
    echo "Ошибка: панель не передала сертификат и закрытый ключ для DNS-режима." >&2
    exit 1
  fi
  mkdir -p "$MP_DIR/certs"
  chmod 700 "$MP_DIR/certs"
  rm -f "$MP_DIR/certs/fullchain.pem.new" "$MP_DIR/certs/privkey.pem.new"
  if ! printf '%s' "$CERT_B64" | base64 -d > "$MP_DIR/certs/fullchain.pem.new"; then
    rm -f "$MP_DIR/certs/fullchain.pem.new" "$MP_DIR/certs/privkey.pem.new"
    echo "Ошибка: не удалось декодировать цепочку сертификата, переданную панелью." >&2
    exit 1
  fi
  if ! printf '%s' "$KEY_B64" | base64 -d > "$MP_DIR/certs/privkey.pem.new"; then
    rm -f "$MP_DIR/certs/fullchain.pem.new" "$MP_DIR/certs/privkey.pem.new"
    echo "Ошибка: не удалось декодировать закрытый ключ, переданный панелью." >&2
    exit 1
  fi
  chmod 600 "$MP_DIR/certs/fullchain.pem.new" "$MP_DIR/certs/privkey.pem.new"
  if ! grep -q 'BEGIN CERTIFICATE' "$MP_DIR/certs/fullchain.pem.new" || ! grep -q 'PRIVATE KEY' "$MP_DIR/certs/privkey.pem.new"; then
    rm -f "$MP_DIR/certs/fullchain.pem.new" "$MP_DIR/certs/privkey.pem.new"
    echo "Ошибка: панель передала повреждённые файлы сертификата." >&2
    exit 1
  fi
  mv -f "$MP_DIR/certs/fullchain.pem.new" "$MP_DIR/certs/fullchain.pem"
  mv -f "$MP_DIR/certs/privkey.pem.new" "$MP_DIR/certs/privkey.pem"
}

port_excluded() {
  case ",$EXCLUDE_PORTS," in
    *,"$1",*) return 0 ;;
  esac
  return 1
}

https_port_candidate_free() {
  local p="$1"
  if port_excluded "$p"; then return 1; fi
  if tcp_port_listening "$p" && ! container_running "$CADDY_CONTAINER"; then return 1; fi
  return 0
}

pick_https_port() {
  local p
  if [ "$HTTPS_PORT_REQ" != auto ]; then
    if ! [[ "$HTTPS_PORT_REQ" =~ ^[0-9]+$ ]] || [ "$HTTPS_PORT_REQ" -lt 1 ] || [ "$HTTPS_PORT_REQ" -gt 65535 ]; then
      echo "Ошибка: некорректный HTTPS-порт." >&2
      exit 1
    fi
    if port_excluded "$HTTPS_PORT_REQ"; then
      echo "Ошибка: HTTPS-порт $HTTPS_PORT_REQ зарезервирован другим сервисом панели." >&2
      exit 1
    fi
    if tcp_port_listening "$HTTPS_PORT_REQ" && ! container_running "$CADDY_CONTAINER"; then
      echo "Ошибка: TCP-порт $HTTPS_PORT_REQ уже занят на ноде." >&2
      exit 1
    fi
    printf '%s' "$HTTPS_PORT_REQ"
    return 0
  fi
  for p in 443 8443 2053 2083 2087 2096 "$WEB_PORT"; do
    if https_port_candidate_free "$p"; then
      printf '%s' "$p"
      return 0
    fi
  done
  for p in $(seq 8092 8199); do
    if https_port_candidate_free "$p"; then
      printf '%s' "$p"
      return 0
    fi
  done
  echo "Ошибка: не удалось подобрать свободный HTTPS-порт на ноде." >&2
  exit 1
}

run_caddy() {
  local https_port="$1" mode="${2:-alpn}"
  docker rm -f "$CADDY_CONTAINER" >/dev/null 2>&1 || true
  mkdir -p "$MP_DIR/caddy/data" "$MP_DIR/caddy/config"
  chmod 700 "$MP_DIR/caddy"
  local cert_args=()
  if [ "$mode" = dns ]; then
    cert_args=(-v "$MP_DIR/certs:/certs:ro")
  fi
  docker run -d --name "$CADDY_CONTAINER" \
    --label "$LABEL_KEY=$LABEL_VALUE" \
    --restart unless-stopped \
    --network "$NETWORK" \
    -p "${https_port}:${https_port}/tcp" \
    -v "$CADDYFILE:/etc/caddy/Caddyfile:ro" \
    "${cert_args[@]+"${cert_args[@]}"}" \
    -v "$MP_DIR/caddy/data:/data" \
    -v "$MP_DIR/caddy/config:/config" \
    "$CADDY_IMAGE" >/dev/null
}

wait_app_ready() {
  local ready=0
  for _ in $(seq 1 30); do
    if container_running "$CONTAINER" && app_healthy; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" != 1 ]; then
    echo "Ошибка: Midnight Protocol не запустился или не отвечает на /health." >&2
    docker logs --tail 30 "$CONTAINER" >&2 || true
    return 1
  fi
}

case "$MODE" in
  install)
    if [ -e "$MP_DIR" ] && ! marker_present; then
      echo "Ошибка: каталог $MP_DIR существует, но не принадлежит панели." >&2
      exit 1
    fi
    ensure_docker
    check_container_name
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi
    echo "Загрузка образа Midnight Protocol..."
    if command -v timeout >/dev/null 2>&1; then
      timeout -s TERM -k 30 1080 docker pull "$IMAGE"
    else
      docker pull "$IMAGE"
    fi
    remove_legacy
    remove_legacy_acme
    rm -rf "$MP_DIR/certs"
    if container_running "$CONTAINER"; then docker stop "$CONTAINER" >/dev/null; fi
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    if tcp_port_listening "$WEB_PORT"; then
      echo "Ошибка: TCP-порт $WEB_PORT уже занят на ноде." >&2
      exit 1
    fi
    mkdir -p "$MP_DIR"
    chmod 700 "$MP_DIR"
    [ -f "$STATE_FILE" ] || : > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    if container_exists "$CADDY_CONTAINER"; then docker rm -f "$CADDY_CONTAINER" >/dev/null 2>&1 || true; fi
    close_firewall_port p80
    close_firewall_port p443
    run_app_http
    if [ "$WEB_BIND_LOCAL" = 0 ]; then open_firewall_port "$WEB_PORT" web; else close_firewall_port web; fi
    write_marker 0 '' "$WEB_PORT"
    if ! wait_app_ready; then exit 1; fi
    printf '%s\n' "$INSTALL_START"
    printf 'web_port=%s\n' "$WEB_PORT"
    printf 'web_bind_local=%s\n' "$WEB_BIND_LOCAL"
    printf '%s\n' "$INSTALL_END"
    ;;
  restart)
    ensure_docker
    check_container_name
    remove_legacy_acme
    if container_exists "$CONTAINER"; then docker restart "$CONTAINER" >/dev/null; fi
    if [ "$(marker_value https_enabled)" = 1 ] && container_exists "$CADDY_CONTAINER"; then
      docker restart "$CADDY_CONTAINER" >/dev/null
    fi
    if ! container_running "$CONTAINER"; then
      echo "Ошибка: контейнер Midnight Protocol не запущен после перезапуска." >&2
      exit 1
    fi
    printf '%s\n' '---DEMENTIA_MIDNIGHT_RESTARTED---'
    ;;
  update)
    ensure_docker
    check_container_name
    remove_legacy_acme
    if ! container_exists "$CONTAINER"; then
      echo "Ошибка: Midnight Protocol не установлен на этой ноде." >&2
      exit 1
    fi
    CUR_PORT=$(configured_web_port)
    WEB_PORT="$CUR_PORT"
    HTTPS_NOW=$(marker_value https_enabled)
    DOMAIN_NOW=$(marker_value https_domain)
    echo "Обновление образа Midnight Protocol..."
    if command -v timeout >/dev/null 2>&1; then
      timeout -s TERM -k 30 1080 docker pull "$IMAGE"
    else
      docker pull "$IMAGE"
    fi
    if [ "$HTTPS_NOW" = 1 ] && validate_domain "$DOMAIN_NOW"; then
      docker pull "$CADDY_IMAGE"
      HTTPS_DOMAIN="$DOMAIN_NOW"
      MODE_NOW=$(marker_value https_mode)
      PORT_NOW=$(marker_value https_port)
      [[ "$PORT_NOW" =~ ^[0-9]+$ ]] || PORT_NOW=443
      if [ "$MODE_NOW" = dns ]; then
        if [ ! -s "$MP_DIR/certs/fullchain.pem" ] || [ ! -s "$MP_DIR/certs/privkey.pem" ]; then
          echo "Ошибка: файлы сертификата DNS-режима не найдены на ноде. Включите HTTPS заново." >&2
          exit 1
        fi
        write_caddyfile_dns "$PORT_NOW"
        run_app_internal
        run_caddy "$PORT_NOW" dns
      else
        write_caddyfile_alpn
        run_app_internal
        run_caddy 443 alpn
      fi
      write_marker 1 "$DOMAIN_NOW" "$WEB_PORT" "$MODE_NOW" "$PORT_NOW"
      if ! container_running "$CONTAINER" || ! container_running "$CADDY_CONTAINER"; then
        echo "Ошибка: контейнеры Midnight Protocol или Caddy не запущены после обновления." >&2
        exit 1
      fi
    else
      if container_exists "$CADDY_CONTAINER"; then docker rm -f "$CADDY_CONTAINER" >/dev/null 2>&1 || true; fi
      docker network rm "$NETWORK" >/dev/null 2>&1 || true
      run_app_http
      if [ "$WEB_BIND_LOCAL" = 0 ]; then open_firewall_port "$WEB_PORT" web; else close_firewall_port web; fi
      write_marker 0 '' "$WEB_PORT"
    fi
    if ! wait_app_ready; then exit 1; fi
    printf '%s\n' '---DEMENTIA_MIDNIGHT_UPDATED---'
    ;;
  set_auth)
    ensure_docker
    check_container_name
    if ! container_exists "$CONTAINER"; then
      echo "Ошибка: Midnight Protocol не установлен на этой ноде." >&2
      exit 1
    fi
    CUR_PORT=$(configured_web_port)
    WEB_PORT="$CUR_PORT"
    HTTPS_NOW=$(marker_value https_enabled)
    if [ "$HTTPS_NOW" = 1 ]; then
      docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
      run_app_internal
    else
      run_app_http
    fi
    if ! container_running "$CONTAINER"; then
      echo "Ошибка: контейнер Midnight Protocol не запущен после изменения режима доступа." >&2
      exit 1
    fi
    if ! wait_app_ready; then exit 1; fi
    printf '%s\n' '---DEMENTIA_MIDNIGHT_AUTH_UPDATED---'
    ;;
  enable_https)
    ensure_docker
    check_container_name
    if ! validate_domain "$HTTPS_DOMAIN"; then
      echo "Ошибка: некорректный домен для HTTPS." >&2
      exit 1
    fi
    if ! container_exists "$CONTAINER"; then
      echo "Ошибка: Midnight Protocol не установлен на этой ноде." >&2
      exit 1
    fi
    CUR_PORT=$(configured_web_port)
    WEB_PORT="$CUR_PORT"
    mkdir -p "$MP_DIR"
    chmod 700 "$MP_DIR"
    if [ "$HTTPS_MODE" = dns ]; then
      HTTPS_PORT_FINAL=$(pick_https_port)
      echo "Выбран HTTPS-порт: $HTTPS_PORT_FINAL"
      write_dns_certs
      remove_legacy_acme
      docker pull "$CADDY_IMAGE"
      docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
      write_caddyfile_dns "$HTTPS_PORT_FINAL"
      run_app_internal
      run_caddy "$HTTPS_PORT_FINAL" dns
      close_firewall_port web
      open_firewall_port "$HTTPS_PORT_FINAL" phttps
      write_marker 1 "$HTTPS_DOMAIN" "$WEB_PORT" dns "$HTTPS_PORT_FINAL"
    else
      if tcp_port_listening 443 && ! container_running "$CADDY_CONTAINER"; then
        echo "Ошибка: порт 443 уже занят другим сервисом на ноде." >&2
        exit 1
      fi
      HTTPS_PORT_FINAL=443
      remove_legacy_acme
      rm -rf "$MP_DIR/certs"
      docker pull "$CADDY_IMAGE"
      docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null
      write_caddyfile_alpn
      run_app_internal
      run_caddy 443 alpn
      close_firewall_port web
      open_firewall_port 443 p443
      write_marker 1 "$HTTPS_DOMAIN" "$WEB_PORT" alpn 443
    fi
    if ! container_running "$CONTAINER" || ! container_running "$CADDY_CONTAINER"; then
      echo "Ошибка: контейнеры Midnight Protocol или Caddy не запущены." >&2
      docker logs --tail 20 "$CADDY_CONTAINER" >&2 || true
      exit 1
    fi
    if ! wait_app_ready; then exit 1; fi
    printf '%s\n' "$HTTPS_ON_START"
    printf 'https_port=%s\n' "$HTTPS_PORT_FINAL"
    printf 'https_mode=%s\n' "$HTTPS_MODE"
    printf '%s\n' "$HTTPS_ON_END"
    ;;
  renew_cert)
    ensure_docker
    check_container_name
    remove_legacy_acme
    if [ "$(marker_value https_enabled)" != 1 ] || [ "$(marker_value https_mode)" != dns ]; then
      echo "Ошибка: на ноде не включён HTTPS в DNS-режиме." >&2
      exit 1
    fi
    if ! validate_domain "$HTTPS_DOMAIN"; then
      echo "Ошибка: некорректный домен для обновления сертификата." >&2
      exit 1
    fi
    if ! container_exists "$CADDY_CONTAINER"; then
      echo "Ошибка: контейнер Caddy не найден на ноде. Включите HTTPS заново." >&2
      exit 1
    fi
    CUR_PORT=$(configured_web_port)
    WEB_PORT="$CUR_PORT"
    HTTPS_PORT_FINAL="$HTTPS_PORT_REQ"
    if [ "$HTTPS_PORT_FINAL" = auto ]; then HTTPS_PORT_FINAL=$(marker_value https_port); fi
    if ! [[ "$HTTPS_PORT_FINAL" =~ ^[0-9]+$ ]] || [ "$HTTPS_PORT_FINAL" -lt 1 ] || [ "$HTTPS_PORT_FINAL" -gt 65535 ]; then
      echo "Ошибка: некорректный HTTPS-порт для обновления сертификата." >&2
      exit 1
    fi
    write_dns_certs
    write_caddyfile_dns "$HTTPS_PORT_FINAL"
    docker restart "$CADDY_CONTAINER" >/dev/null
    sleep 1
    if ! container_running "$CADDY_CONTAINER"; then
      echo "Ошибка: Caddy не запустился с обновлённым сертификатом." >&2
      docker logs --tail 20 "$CADDY_CONTAINER" >&2 || true
      exit 1
    fi
    write_marker 1 "$HTTPS_DOMAIN" "$WEB_PORT" dns "$HTTPS_PORT_FINAL"
    printf '%s\n' "$HTTPS_ON_START"
    printf 'https_port=%s\n' "$HTTPS_PORT_FINAL"
    printf 'https_mode=dns\n'
    printf '%s\n' "$HTTPS_ON_END"
    ;;
  disable_https)
    ensure_docker
    check_container_name
    CUR_PORT=$(configured_web_port)
    WEB_PORT="$CUR_PORT"
    if tcp_port_listening "$WEB_PORT" && ! container_running "$CONTAINER"; then
      echo "Ошибка: TCP-порт $WEB_PORT уже занят на ноде." >&2
      exit 1
    fi
    if container_exists "$CADDY_CONTAINER"; then docker rm -f "$CADDY_CONTAINER" >/dev/null 2>&1 || true; fi
    remove_legacy_acme
    rm -rf "$MP_DIR/certs"
    close_firewall_port p80
    close_firewall_port p443
    close_firewall_port phttps
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    run_app_http
    if [ "$WEB_BIND_LOCAL" = 0 ]; then open_firewall_port "$WEB_PORT" web; else close_firewall_port web; fi
    write_marker 0 '' "$WEB_PORT"
    if ! wait_app_ready; then exit 1; fi
    printf '%s\n' '---DEMENTIA_MIDNIGHT_HTTPS_OFF---'
    ;;
  status)
    if ! command -v docker >/dev/null 2>&1; then
      printf '%s\n' "$STATUS_START" 'app=missing' 'caddy=missing' 'https_enabled=0' 'https_domain=' 'https_mode=alpn' 'https_port=443' "web_port=$(configured_web_port)" "web_bind_local=$(configured_web_bind_local)" 'healthy=0' 'require_token=1' "$STATUS_END"
      exit 0
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_name
    if container_managed "$CONTAINER"; then
      if container_running "$CONTAINER"; then app_state=running; else app_state=stopped; fi
    else
      app_state=missing
    fi
    if container_managed "$CADDY_CONTAINER"; then
      if container_running "$CADDY_CONTAINER"; then caddy_state=running; else caddy_state=stopped; fi
    else
      caddy_state=missing
    fi
    healthy=0
    if [ "$app_state" = running ] && command -v curl >/dev/null 2>&1; then
      WEB_PORT=$(configured_web_port)
      if app_healthy; then healthy=1; fi
    fi
    require_token=1
    if [ "$app_state" != missing ]; then
      cur_token_file=$(docker container inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$CONTAINER" 2>/dev/null | sed -n 's/^ACCESS_TOKEN_FILE=//p' | head -n 1 || true)
      if [ -z "$cur_token_file" ]; then
        require_token=0
      fi
    fi
    printf '%s\n' "$STATUS_START"
    printf 'app=%s\n' "$app_state"
    printf 'caddy=%s\n' "$caddy_state"
    printf 'https_enabled=%s\n' "$(marker_value https_enabled || printf '0')"
    printf 'https_domain=%s\n' "$(marker_value https_domain)"
    printf 'https_mode=%s\n' "$(marker_value https_mode)"
    printf 'https_port=%s\n' "$(marker_value https_port)"
    printf 'web_port=%s\n' "$(configured_web_port)"
    printf 'web_bind_local=%s\n' "$(configured_web_bind_local)"
    printf 'healthy=%s\n' "$healthy"
    printf 'require_token=%s\n' "$require_token"
    printf '%s\n' "$STATUS_END"
    ;;
  remove)
    if command -v docker >/dev/null 2>&1; then
      docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
      if container_managed "$CONTAINER"; then docker rm -f "$CONTAINER" >/dev/null; fi
      if container_managed "$CADDY_CONTAINER"; then docker rm -f "$CADDY_CONTAINER" >/dev/null 2>&1 || true; fi
      remove_legacy_acme
      remove_legacy
      docker network rm "$NETWORK" >/dev/null 2>&1 || true
    fi
    if marker_present; then
      close_firewall_port web
      close_firewall_port p80
      close_firewall_port p443
      close_firewall_port phttps
      rm -rf "$MP_DIR"
    fi
    printf '%s\n' '---DEMENTIA_MIDNIGHT_REMOVED---'
    ;;
esac
