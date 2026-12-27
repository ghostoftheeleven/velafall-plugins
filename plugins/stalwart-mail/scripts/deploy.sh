#!/bin/bash
set -euo pipefail

# include shared/ufw.sh
umask 077

MODE="${STALWART_MODE:-}"
ADMIN_PORT="${STALWART_ADMIN_PORT:-8085}"
WEBMAIL_ENABLED="${STALWART_WEBMAIL:-0}"
WEBMAIL_PORT="${STALWART_WEBMAIL_PORT:-8086}"
WEB_BIND_LOCAL="${STALWART_WEB_BIND_LOCAL:-0}"
BEHIND_CADDY="${STALWART_BEHIND_CADDY:-0}"
MAIL_HOST="${STALWART_MAIL_HOST:-}"
BASE_DIR=/opt/dementia-stalwart
DATA_DIR="$BASE_DIR/data"
ETC_DIR="$BASE_DIR/etc"
WEBMAIL_DIR="$BASE_DIR/snappymail"
IMAGE=stalwartlabs/stalwart:v1@sha256:df7bab393cf4cf35c66358cec777d8329049b523ec0a3846f79741f9136b4518
WEBMAIL_IMAGE=djmaze/snappymail:v3.3.1@sha256:9f23968311704e12d90d2c78bcbcc58e54084cef66df4f7f8d3a5664b5c7e175
CONTAINER=dementia-stalwart
WEBMAIL_CONTAINER=dementia-stalwart-webmail
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=stalwart-mail
MARKER="$BASE_DIR/dementia.env"
SECRET_FILE="$BASE_DIR/admin.secret"
STATE_FILE="$BASE_DIR/system-state"
STATUS_START='---DEMENTIA_STALWART_STATUS---'
STATUS_END='---END_DEMENTIA_STALWART_STATUS---'
INSTALL_START='---DEMENTIA_STALWART_OK---'
INSTALL_END='---END_DEMENTIA_STALWART_OK---'
PORT25_START='---DEMENTIA_STALWART_PORT25---'
PORT25_END='---END_DEMENTIA_STALWART_PORT25---'
BACKUP="${CONTAINER}.rollback-$$"
WEBMAIL_BACKUP="${WEBMAIL_CONTAINER}.rollback-$$"
PREVIOUS_RUNNING=0
PREVIOUS_WEBMAIL_RUNNING=0
HAD_PREVIOUS=0
PRESERVE_DATA=0
INSTALL_ACTIVE=0
REPLACEMENT_STARTED=0
DATA_TOUCHED=0
FIREWALL_TOUCHED=0

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi

case "$MODE" in
  install|status|restart|check-port25|remove) ;;
  *) echo "Ошибка: неизвестная операция Stalwart Mail" >&2; exit 1 ;;
esac

if ! [[ "$ADMIN_PORT" =~ ^[0-9]+$ ]] || [ "$ADMIN_PORT" -lt 1024 ] || [ "$ADMIN_PORT" -gt 65535 ]; then
  echo "Ошибка: некорректный порт веб-админки Stalwart." >&2
  exit 1
fi

if ! [[ "$WEBMAIL_PORT" =~ ^[0-9]+$ ]] || [ "$WEBMAIL_PORT" -lt 1024 ] || [ "$WEBMAIL_PORT" -gt 65535 ]; then
  echo "Ошибка: некорректный порт веб-почты SnappyMail." >&2
  exit 1
fi

if [ "$WEB_BIND_LOCAL" != 0 ] && [ "$WEB_BIND_LOCAL" != 1 ]; then
  echo "Ошибка: STALWART_WEB_BIND_LOCAL должен быть 0 или 1." >&2
  exit 1
fi

if [ "$BEHIND_CADDY" != 0 ] && [ "$BEHIND_CADDY" != 1 ]; then
  echo "Ошибка: STALWART_BEHIND_CADDY должен быть 0 или 1." >&2
  exit 1
fi

if [ "$MODE" = install ] && ! [[ "$MAIL_HOST" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
  echo "Ошибка: некорректный hostname почтового сервера для Stalwart." >&2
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

check_container_names() {
  for name in "$CONTAINER" "$WEBMAIL_CONTAINER"; do
    if container_exists "$name" && ! container_managed "$name"; then
      echo "Ошибка: контейнер $name существует, но не принадлежит панели." >&2
      exit 1
    fi
  done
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

marker_value() {
  local value=''
  if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-stalwart' "$MARKER"; then
    value=$(sed -n "s/^$1=//p" "$MARKER" 2>/dev/null | head -n 1 || true)
  fi
  printf '%s' "$value"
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
  fi
}

open_firewall() {
  open_firewall_port 25 p25
  open_firewall_port 143 p143
  if [ "$BEHIND_CADDY" != 1 ]; then
    open_firewall_port 443 p443
  fi
  open_firewall_port 465 p465
  open_firewall_port 587 p587
  open_firewall_port 993 p993
  open_firewall_port 4190 p4190
  if [ "$WEB_BIND_LOCAL" != 1 ]; then
    open_firewall_port "$ADMIN_PORT" admin
    if [ "$WEBMAIL_ENABLED" = 1 ]; then
      open_firewall_port "$WEBMAIL_PORT" webmail
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --reload >/dev/null
  fi
}

close_firewall() {
  local key port keys
  keys="p25 p143 p465 p587 p993 p4190 admin webmail"
  if [ "$BEHIND_CADDY" != 1 ]; then
    keys="p25 p143 p443 p465 p587 p993 p4190 admin webmail"
  fi
  for key in $keys; do
    if command -v ufw >/dev/null 2>&1; then
      port=$(state_value "ufw_${key}")
      if [[ "$port" =~ ^[0-9]+$ ]]; then ufw --force delete allow "${port}/tcp" >/dev/null 2>&1 || true; fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
      port=$(state_value "fw_${key}")
      if [[ "$port" =~ ^[0-9]+$ ]]; then firewall-cmd --permanent --remove-port="${port}/tcp" >/dev/null 2>&1 || true; fi
    fi
  done
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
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

extract_bootstrap_password() {
  local logs pass=''
  logs=$(docker logs "$CONTAINER" 2>&1 || true)
  pass=$(printf '%s\n' "$logs" | sed -nE "s/.*secret[[:space:]]+['\"]?([A-Za-z0-9._!@#%^&*+-]{8,64})['\"]?.*/\1/p" | head -n 1 || true)
  if [ -z "$pass" ]; then
    pass=$(printf '%s\n' "$logs" | sed -nE "s/.*password[[:space:]]*[:=]?[[:space:]]*['\"]?([A-Za-z0-9._!@#%^&*+-]{8,64})['\"]?.*/\1/ip" | head -n 1 || true)
  fi
  printf '%s' "$pass"
}

restore_previous_containers() {
  if container_exists "$BACKUP"; then docker rename "$BACKUP" "$CONTAINER" >/dev/null 2>&1 || true; fi
  if container_exists "$WEBMAIL_BACKUP"; then docker rename "$WEBMAIL_BACKUP" "$WEBMAIL_CONTAINER" >/dev/null 2>&1 || true; fi
  if [ "$PREVIOUS_RUNNING" = 1 ] && container_exists "$CONTAINER"; then docker start "$CONTAINER" >/dev/null 2>&1 || true; fi
  if [ "$PREVIOUS_WEBMAIL_RUNNING" = 1 ] && container_exists "$WEBMAIL_CONTAINER"; then docker start "$WEBMAIL_CONTAINER" >/dev/null 2>&1 || true; fi
}

# Релизы плагина до 1.2.0 монтировали неиспользуемый образом каталог /opt/stalwart:
# config.json и почта жили в анонимных томах внутри контейнера. Переносим их
# в привязанные каталоги хоста из остановленного контейнера до его удаления.
migrate_legacy_data() {
  if ! container_exists "$BACKUP"; then return; fi
  if [ -f "$ETC_DIR/config.json" ]; then return; fi
  if docker cp "$BACKUP:/etc/stalwart/." "$ETC_DIR/" >/dev/null 2>&1; then
    echo "Перенос конфигурации Stalwart из прежнего контейнера в $ETC_DIR..."
  fi
  docker cp "$BACKUP:/var/lib/stalwart/." "$DATA_DIR/" >/dev/null 2>&1 || true
  chown -R 2000:2000 "$ETC_DIR" "$DATA_DIR" 2>/dev/null || true
  if [ ! -f "$ETC_DIR/config.json" ]; then
    echo "Внимание: конфигурация прежней установки не найдена в контейнере, сервер откроет мастер настройки заново."
  fi
}

cleanup_install() {
  local result=$?
  trap - EXIT
  if [ "$INSTALL_ACTIVE" = 1 ] && [ "$result" -ne 0 ]; then
    if [ "$REPLACEMENT_STARTED" = 1 ]; then
      for name in "$CONTAINER" "$WEBMAIL_CONTAINER"; do
        if container_exists "$name" && container_managed "$name"; then docker rm -f "$name" >/dev/null 2>&1 || true; fi
      done
    fi
    restore_previous_containers
    if [ "$FIREWALL_TOUCHED" = 1 ] && [ "$HAD_PREVIOUS" = 0 ]; then close_firewall; fi
    if [ "$DATA_TOUCHED" = 1 ] && [ "$PRESERVE_DATA" = 0 ]; then rm -rf "$BASE_DIR"; fi
  fi
  exit "$result"
}

case "$MODE" in
  install)
    if [ -e "$BASE_DIR" ] && { [ ! -f "$MARKER" ] || ! grep -Fxq 'managed_by=dementia-panel-stalwart' "$MARKER"; }; then
      echo "Ошибка: каталог $BASE_DIR существует, но не принадлежит панели." >&2
      exit 1
    fi
    if command -v docker >/dev/null 2>&1; then check_container_names; fi
    ensure_docker
    check_container_names
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi

    echo "Загрузка официального образа Stalwart Mail Server..."
    if command -v timeout >/dev/null 2>&1; then
      timeout -s TERM -k 30 1080 docker pull "$IMAGE"
    else
      docker pull "$IMAGE"
    fi
    if [ "$WEBMAIL_ENABLED" = 1 ]; then
      echo "Загрузка образа веб-почты SnappyMail..."
      if command -v timeout >/dev/null 2>&1; then
        timeout -s TERM -k 30 600 docker pull "$WEBMAIL_IMAGE"
      else
        docker pull "$WEBMAIL_IMAGE"
      fi
    fi

    if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-stalwart' "$MARKER" && [ -d "$DATA_DIR" ]; then
      PRESERVE_DATA=1
    fi
    if container_exists "$CONTAINER" || container_exists "$WEBMAIL_CONTAINER"; then HAD_PREVIOUS=1; fi
    if container_managed "$CONTAINER" && container_running "$CONTAINER"; then PREVIOUS_RUNNING=1; fi
    if container_managed "$WEBMAIL_CONTAINER" && container_running "$WEBMAIL_CONTAINER"; then PREVIOUS_WEBMAIL_RUNNING=1; fi
    INSTALL_ACTIVE=1
    trap cleanup_install EXIT

    if [ "$PREVIOUS_RUNNING" = 1 ]; then docker stop "$CONTAINER" >/dev/null; fi
    if [ "$PREVIOUS_WEBMAIL_RUNNING" = 1 ]; then docker stop "$WEBMAIL_CONTAINER" >/dev/null; fi

    PORTS_TO_CHECK=(25 143 465 587 993 4190 "$ADMIN_PORT")
    if [ "$BEHIND_CADDY" = 1 ]; then
      PORTS_TO_CHECK+=(8443)
    else
      PORTS_TO_CHECK+=(443)
    fi
    for port in "${PORTS_TO_CHECK[@]}"; do
      if tcp_port_listening "$port"; then
        echo "Ошибка: TCP-порт $port уже занят на ноде другим процессом." >&2
        exit 1
      fi
    done
    if [ "$WEBMAIL_ENABLED" = 1 ] && tcp_port_listening "$WEBMAIL_PORT"; then
      echo "Ошибка: TCP-порт $WEBMAIL_PORT для веб-почты уже занят на ноде." >&2
      exit 1
    fi

    if container_exists "$CONTAINER"; then docker rename "$CONTAINER" "$BACKUP" >/dev/null; fi
    if container_exists "$WEBMAIL_CONTAINER"; then docker rename "$WEBMAIL_CONTAINER" "$WEBMAIL_BACKUP" >/dev/null; fi
    REPLACEMENT_STARTED=1

    DATA_TOUCHED=1
    mkdir -p "$DATA_DIR" "$ETC_DIR" "$WEBMAIL_DIR"
    chmod 700 "$BASE_DIR"
    migrate_legacy_data
    chown 2000:2000 "$DATA_DIR" "$ETC_DIR"
    [ -f "$STATE_FILE" ] || : > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    printf 'managed_by=dementia-panel-stalwart\nimage=%s\nadmin_port=%s\nwebmail=%s\nwebmail_port=%s\nbehind_caddy=%s\n' "$IMAGE" "$ADMIN_PORT" "$WEBMAIL_ENABLED" "$WEBMAIL_PORT" "$BEHIND_CADDY" > "$MARKER.new"
    chmod 600 "$MARKER.new"
    mv -f "$MARKER.new" "$MARKER"

    FIREWALL_TOUCHED=1
    open_firewall

    ADMIN_PUBLISH="${ADMIN_PORT}:8080/tcp"
    WEBMAIL_PUBLISH="${WEBMAIL_PORT}:8888/tcp"
    if [ "$WEB_BIND_LOCAL" = 1 ]; then
      ADMIN_PUBLISH="127.0.0.1:${ADMIN_PORT}:8080/tcp"
      WEBMAIL_PUBLISH="127.0.0.1:${WEBMAIL_PORT}:8888/tcp"
    fi

    DOCKER_PORT_ARGS=(
      -p 25:25/tcp
      -p 143:143/tcp
      -p 465:465/tcp
      -p 587:587/tcp
      -p 993:993/tcp
      -p 4190:4190/tcp
      -p "$ADMIN_PUBLISH"
    )
    if [ "$BEHIND_CADDY" = 1 ]; then
      DOCKER_PORT_ARGS+=(-p 127.0.0.1:8443:443/tcp)
    else
      DOCKER_PORT_ARGS+=(-p 443:443/tcp)
    fi

    docker run -d --name "$CONTAINER" --init \
      --label "$LABEL_KEY=$LABEL_VALUE" \
      --label io.dementia-panel.component=stalwart \
      --restart unless-stopped \
      -e "STALWART_HOSTNAME=$MAIL_HOST" \
      -e "STALWART_PUBLIC_URL=https://$MAIL_HOST" \
      "${DOCKER_PORT_ARGS[@]}" \
      -v "$ETC_DIR:/etc/stalwart" \
      -v "$DATA_DIR:/var/lib/stalwart" \
      "$IMAGE" >/dev/null

    if [ "$WEBMAIL_ENABLED" = 1 ]; then
      docker run -d --name "$WEBMAIL_CONTAINER" \
        --label "$LABEL_KEY=$LABEL_VALUE" \
        --label io.dementia-panel.component=snappymail \
        --restart unless-stopped \
        -p "$WEBMAIL_PUBLISH" \
        -v "$WEBMAIL_DIR:/var/lib/snappymail" \
        "$WEBMAIL_IMAGE" >/dev/null
    fi

    READY=0
    FOUND_PASS=''
    for _ in $(seq 1 30); do
      if container_running "$CONTAINER" && { tcp_port_listening "$ADMIN_PORT" || { [ "$BEHIND_CADDY" = 1 ] && tcp_port_listening 8443; } || { [ "$BEHIND_CADDY" != 1 ] && tcp_port_listening 443; }; }; then
        if [ "$WEBMAIL_ENABLED" != 1 ] || { container_running "$WEBMAIL_CONTAINER" && tcp_port_listening "$WEBMAIL_PORT"; }; then
          if [ "$PRESERVE_DATA" = 0 ] && [ -z "$FOUND_PASS" ]; then
            FOUND_PASS=$(extract_bootstrap_password)
            if [ -n "$FOUND_PASS" ]; then
              printf '%s\n' "$FOUND_PASS" > "$SECRET_FILE"
              chmod 600 "$SECRET_FILE"
            fi
          fi
          if [ "$PRESERVE_DATA" = 1 ] || [ -n "$FOUND_PASS" ]; then
            READY=1
            break
          fi
          READY=1
        fi
      fi
      sleep 1
    done
    if [ "$READY" != 1 ]; then
      echo "Ошибка: Stalwart Mail не запустился или не слушает нужные порты." >&2
      docker logs --tail 40 "$CONTAINER" >&2 || true
      exit 1
    fi

    if [ -z "$FOUND_PASS" ] && [ -s "$SECRET_FILE" ]; then
      FOUND_PASS=$(tr -d '\r\n' < "$SECRET_FILE")
    fi
    for name in "$BACKUP" "$WEBMAIL_BACKUP"; do
      if container_exists "$name"; then docker rm "$name" >/dev/null; fi
    done
    INSTALL_ACTIVE=0
    CONFIGURED=0
    if [ -f "$ETC_DIR/config.json" ]; then CONFIGURED=1; fi
    printf '%s\n' "$INSTALL_START"
    printf 'admin_port=%s\n' "$ADMIN_PORT"
    printf 'webmail=%s\n' "$WEBMAIL_ENABLED"
    printf 'webmail_port=%s\n' "$WEBMAIL_PORT"
    printf 'behind_caddy=%s\n' "$BEHIND_CADDY"
    printf 'configured=%s\n' "$CONFIGURED"
    if [ -n "$FOUND_PASS" ]; then
      printf 'password=%s\n' "$FOUND_PASS"
    else
      printf 'password=-\n'
    fi
    printf '%s\n' "$INSTALL_END"
    ;;
  status)
    if ! command -v docker >/dev/null 2>&1; then
      printf '%s\n' "$STATUS_START" 'stalwart=missing' 'webmail=missing' "admin_port=$ADMIN_PORT" 'webmail_enabled=0' "webmail_port=$WEBMAIL_PORT" "$STATUS_END"
      exit 0
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_names
    CUR_ADMIN=$(marker_value admin_port)
    [ -n "$CUR_ADMIN" ] || CUR_ADMIN="$ADMIN_PORT"
    CUR_WM=$(marker_value webmail)
    [ -n "$CUR_WM" ] || CUR_WM=0
    CUR_WM_PORT=$(marker_value webmail_port)
    [ -n "$CUR_WM_PORT" ] || CUR_WM_PORT="$WEBMAIL_PORT"
    CUR_BEHIND_CADDY=$(marker_value behind_caddy)
    [ -n "$CUR_BEHIND_CADDY" ] || CUR_BEHIND_CADDY="$BEHIND_CADDY"
    if container_managed "$CONTAINER"; then
      if container_running "$CONTAINER"; then st_state=running; else st_state=stopped; fi
    else
      st_state=missing
    fi
    if container_managed "$WEBMAIL_CONTAINER"; then
      if container_running "$WEBMAIL_CONTAINER"; then wm_state=running; else wm_state=stopped; fi
    else
      wm_state=missing
    fi
    configured=0
    if [ -f "$ETC_DIR/config.json" ]; then
      configured=1
    elif [ "$st_state" = running ] && docker exec "$CONTAINER" test -f /etc/stalwart/config.json >/dev/null 2>&1; then
      configured=1
    fi
    printf '%s\n' "$STATUS_START"
    printf 'stalwart=%s\n' "$st_state"
    printf 'webmail=%s\n' "$wm_state"
    printf 'admin_port=%s\n' "$CUR_ADMIN"
    printf 'webmail_enabled=%s\n' "$CUR_WM"
    printf 'webmail_port=%s\n' "$CUR_WM_PORT"
    printf 'behind_caddy=%s\n' "$CUR_BEHIND_CADDY"
    printf 'configured=%s\n' "$configured"
    printf '%s\n' "$STATUS_END"
    ;;
  restart)
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_names
    if ! container_managed "$CONTAINER"; then
      echo "Ошибка: контейнер Stalwart Mail не установлен на этой ноде." >&2
      exit 1
    fi
    CUR_ADMIN=$(marker_value admin_port)
    [ -n "$CUR_ADMIN" ] || CUR_ADMIN="$ADMIN_PORT"
    CUR_BEHIND_CADDY=$(marker_value behind_caddy)
    [ -n "$CUR_BEHIND_CADDY" ] || CUR_BEHIND_CADDY="$BEHIND_CADDY"
    docker restart "$CONTAINER" >/dev/null
    if container_managed "$WEBMAIL_CONTAINER"; then
      docker restart "$WEBMAIL_CONTAINER" >/dev/null
    fi
    READY=0
    for _ in $(seq 1 30); do
      if container_running "$CONTAINER" && { tcp_port_listening "$CUR_ADMIN" || { [ "$CUR_BEHIND_CADDY" = 1 ] && tcp_port_listening 8443; } || { [ "$CUR_BEHIND_CADDY" != 1 ] && tcp_port_listening 443; }; }; then
        READY=1
        break
      fi
      sleep 1
    done
    if [ "$READY" != 1 ]; then
      echo "Ошибка: Stalwart Mail не поднялся после перезапуска." >&2
      docker logs --tail 30 "$CONTAINER" >&2 || true
      exit 1
    fi
    printf '%s\n' '---DEMENTIA_STALWART_RESTARTED---'
    ;;
  check-port25)
    OUT_OPEN=0
    TESTED_HOST=''
    for target in gmail-smtp-in.l.google.com mx.yandex.ru; do
      if timeout 4 bash -c "exec 3<>/dev/tcp/${target}/25" >/dev/null 2>&1; then
        OUT_OPEN=1
        TESTED_HOST="$target"
        break
      fi
    done
    printf '%s\n' "$PORT25_START"
    printf 'outbound_25=%s\n' "$OUT_OPEN"
    printf 'tested_host=%s\n' "$TESTED_HOST"
    printf '%s\n' "$PORT25_END"
    ;;
  remove)
    if command -v docker >/dev/null 2>&1; then
      docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
      check_container_names
      for name in "$CONTAINER" "$WEBMAIL_CONTAINER"; do
        if container_managed "$name"; then docker rm -f "$name" >/dev/null; fi
      done
    fi
    if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-stalwart' "$MARKER"; then
      close_firewall
      rm -rf "$BASE_DIR"
    fi
    printf '%s\n' '---DEMENTIA_STALWART_REMOVED---'
    ;;
esac
