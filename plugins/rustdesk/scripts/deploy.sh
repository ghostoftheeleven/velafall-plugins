#!/bin/bash
set -euo pipefail

# include shared/ufw.sh
umask 077

MODE="${RUSTDESK_MODE:-}"
RELAY_HOST="${RUSTDESK_RELAY_HOST:-}"
ENCRYPTED_ONLY="${RUSTDESK_ENCRYPTED_ONLY:-1}"
ALWAYS_USE_RELAY="${RUSTDESK_ALWAYS_USE_RELAY:-0}"
ENABLE_WS="${RUSTDESK_ENABLE_WS:-0}"
RUSTDESK_DIR=/opt/dementia-rustdesk
IMAGE=rustdesk/rustdesk-server:1.1.16@sha256:8ecdab65deb7c84652a626380e31d11a8f1fbafd97916d57f95c20628f943c00
HBBS=dementia-rustdesk-hbbs
HBBR=dementia-rustdesk-hbbr
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=rustdesk
MARKER="$RUSTDESK_DIR/dementia.env"
HBBS_BACKUP="${HBBS}.rollback-$$"
HBBR_BACKUP="${HBBR}.rollback-$$"
PREVIOUS_HBBS_RUNNING=0
PREVIOUS_HBBR_RUNNING=0
HAD_PREVIOUS_CONTAINERS=0
PRESERVE_DATA=0
INSTALL_ACTIVE=0
REPLACEMENT_STARTED=0
DATA_TOUCHED=0
FIREWALL_TOUCHED=0
INSTALL_UFW_TCP_PRESENT=0
INSTALL_UFW_UDP_PRESENT=0
INSTALL_FIREWALLD_TCP_PRESENT=0
INSTALL_FIREWALLD_UDP_PRESENT=0
INSTALL_UFW_WS_PRESENT=0
INSTALL_FIREWALLD_WS_PRESENT=0

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi

case "$MODE" in
  install|update|status|remove|restart|logs|rotate-key) ;;
  *) echo "Ошибка: неизвестная операция RustDesk" >&2; exit 1 ;;
esac

case "$ENCRYPTED_ONLY$ALWAYS_USE_RELAY$ENABLE_WS" in
  *[!01]*) echo "Ошибка: параметры безопасности RustDesk должны быть 0 или 1" >&2; exit 1 ;;
esac

container_exists() {
  docker container inspect "$1" >/dev/null 2>&1
}

container_managed() {
  [ "$(docker container inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$1" 2>/dev/null || true)" = "$LABEL_VALUE" ]
}

check_container_names() {
  for name in "$HBBS" "$HBBR"; do
    if container_exists "$name" && ! container_managed "$name"; then
      echo "Ошибка: контейнер $name существует, но не принадлежит панели." >&2
      exit 1
    fi
  done
}

state_value() {
  local value
  value=$(sed -n "s/^$1=//p" "$RUSTDESK_DIR/firewall-state" 2>/dev/null | head -n 1 || true)
  case "$value" in 1) printf '1' ;; *) printf '0' ;; esac
}

set_state() {
  local key="$1" value="$2" file="$RUSTDESK_DIR/firewall-state"
  if [ -f "$file" ]; then
    sed "/^${key}=/d" "$file" > "$file.new"
  else
    : > "$file.new"
  fi
  printf '%s=%s\n' "$key" "$value" >> "$file.new"
  chmod 600 "$file.new"
  mv -f "$file.new" "$file"
}

ufw_tcp_rule_present() {
  command -v ufw >/dev/null 2>&1 && ufw_has_rule '21115:21117/tcp'
}

ufw_udp_rule_present() {
  command -v ufw >/dev/null 2>&1 && ufw_has_rule '21116/udp'
}

ufw_ws_rule_present() {
  command -v ufw >/dev/null 2>&1 && ufw_has_rule '21118:21119/tcp'
}

firewalld_tcp_rule_present() {
  command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && firewall-cmd --permanent --query-port=21115-21117/tcp >/dev/null 2>&1
}

firewalld_udp_rule_present() {
  command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && firewall-cmd --permanent --query-port=21116/udp >/dev/null 2>&1
}

firewalld_ws_rule_present() {
  command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && firewall-cmd --permanent --query-port=21118-21119/tcp >/dev/null 2>&1
}

open_firewall() {
  if command -v ufw >/dev/null 2>&1; then
    if ! ufw_tcp_rule_present; then
      ufw allow 21115:21117/tcp >/dev/null
      set_state ufw_tcp_added 1
    fi
    if ! ufw_udp_rule_present; then
      ufw allow 21116/udp >/dev/null
      set_state ufw_udp_added 1
    fi
    if [ "$ENABLE_WS" = 1 ] && ! ufw_ws_rule_present; then
      ufw allow 21118:21119/tcp >/dev/null
      set_state ufw_ws_tcp_added 1
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewalld_tcp_rule_present; then
      firewall-cmd --permanent --add-port=21115-21117/tcp >/dev/null
      set_state firewalld_tcp_added 1
    fi
    if ! firewalld_udp_rule_present; then
      firewall-cmd --permanent --add-port=21116/udp >/dev/null
      set_state firewalld_udp_added 1
    fi
    if [ "$ENABLE_WS" = 1 ] && ! firewalld_ws_rule_present; then
      firewall-cmd --permanent --add-port=21118-21119/tcp >/dev/null
      set_state firewalld_ws_tcp_added 1
    fi
    firewall-cmd --reload >/dev/null
  fi
}

close_ws_firewall() {
  if command -v ufw >/dev/null 2>&1; then
    if [ "$(state_value ufw_ws_tcp_added)" = 1 ]; then
      ufw --force delete allow 21118:21119/tcp >/dev/null 2>&1 || true
      if ! ufw_ws_rule_present; then set_state ufw_ws_tcp_added 0; fi
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$(state_value firewalld_ws_tcp_added)" = 1 ]; then
      firewall-cmd --permanent --remove-port=21118-21119/tcp >/dev/null 2>&1 || true
      if ! firewalld_ws_rule_present; then set_state firewalld_ws_tcp_added 0; fi
      firewall-cmd --reload >/dev/null 2>&1 || true
    fi
  fi
}

close_firewall() {
  if command -v ufw >/dev/null 2>&1; then
    if [ "$(state_value ufw_tcp_added)" = 1 ]; then ufw --force delete allow 21115:21117/tcp >/dev/null 2>&1 || true; fi
    if [ "$(state_value ufw_udp_added)" = 1 ]; then ufw --force delete allow 21116/udp >/dev/null 2>&1 || true; fi
    if [ "$(state_value ufw_ws_tcp_added)" = 1 ]; then ufw --force delete allow 21118:21119/tcp >/dev/null 2>&1 || true; fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$(state_value firewalld_tcp_added)" = 1 ]; then firewall-cmd --permanent --remove-port=21115-21117/tcp >/dev/null 2>&1 || true; fi
    if [ "$(state_value firewalld_udp_added)" = 1 ]; then firewall-cmd --permanent --remove-port=21116/udp >/dev/null 2>&1 || true; fi
    if [ "$(state_value firewalld_ws_tcp_added)" = 1 ]; then firewall-cmd --permanent --remove-port=21118-21119/tcp >/dev/null 2>&1 || true; fi
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

snapshot_install_firewall() {
  INSTALL_UFW_TCP_PRESENT=0
  INSTALL_UFW_UDP_PRESENT=0
  INSTALL_FIREWALLD_TCP_PRESENT=0
  INSTALL_FIREWALLD_UDP_PRESENT=0
  INSTALL_UFW_WS_PRESENT=0
  INSTALL_FIREWALLD_WS_PRESENT=0
  if ufw_tcp_rule_present; then INSTALL_UFW_TCP_PRESENT=1; fi
  if ufw_udp_rule_present; then INSTALL_UFW_UDP_PRESENT=1; fi
  if firewalld_tcp_rule_present; then INSTALL_FIREWALLD_TCP_PRESENT=1; fi
  if firewalld_udp_rule_present; then INSTALL_FIREWALLD_UDP_PRESENT=1; fi
  if ufw_ws_rule_present; then INSTALL_UFW_WS_PRESENT=1; fi
  if firewalld_ws_rule_present; then INSTALL_FIREWALLD_WS_PRESENT=1; fi
}

rollback_install_firewall() {
  local reload_firewalld=0
  if command -v ufw >/dev/null 2>&1; then
    if [ "$INSTALL_UFW_TCP_PRESENT" = 0 ] && [ "$(state_value ufw_tcp_added)" = 1 ]; then
      ufw --force delete allow 21115:21117/tcp >/dev/null 2>&1 || true
      if ! ufw_tcp_rule_present; then set_state ufw_tcp_added 0; fi
    fi
    if [ "$INSTALL_UFW_UDP_PRESENT" = 0 ] && [ "$(state_value ufw_udp_added)" = 1 ]; then
      ufw --force delete allow 21116/udp >/dev/null 2>&1 || true
      if ! ufw_udp_rule_present; then set_state ufw_udp_added 0; fi
    fi
    if [ "$INSTALL_UFW_WS_PRESENT" = 0 ] && [ "$(state_value ufw_ws_tcp_added)" = 1 ]; then
      ufw --force delete allow 21118:21119/tcp >/dev/null 2>&1 || true
      if ! ufw_ws_rule_present; then set_state ufw_ws_tcp_added 0; fi
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$INSTALL_FIREWALLD_TCP_PRESENT" = 0 ] && [ "$(state_value firewalld_tcp_added)" = 1 ]; then
      firewall-cmd --permanent --remove-port=21115-21117/tcp >/dev/null 2>&1 || true
      if ! firewalld_tcp_rule_present; then set_state firewalld_tcp_added 0; fi
      reload_firewalld=1
    fi
    if [ "$INSTALL_FIREWALLD_UDP_PRESENT" = 0 ] && [ "$(state_value firewalld_udp_added)" = 1 ]; then
      firewall-cmd --permanent --remove-port=21116/udp >/dev/null 2>&1 || true
      if ! firewalld_udp_rule_present; then set_state firewalld_udp_added 0; fi
      reload_firewalld=1
    fi
    if [ "$INSTALL_FIREWALLD_WS_PRESENT" = 0 ] && [ "$(state_value firewalld_ws_tcp_added)" = 1 ]; then
      firewall-cmd --permanent --remove-port=21118-21119/tcp >/dev/null 2>&1 || true
      if ! firewalld_ws_rule_present; then set_state firewalld_ws_tcp_added 0; fi
      reload_firewalld=1
    fi
    if [ "$reload_firewalld" = 1 ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi
  fi
}
container_running() {
  [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" = true ]
}

tcp_port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltn 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$" ) { found=1 } END { exit !found }'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lnt 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$" ) { found=1 } END { exit !found }'
  else
    echo "Ошибка: для проверки портов нужен ss или netstat." >&2
    return 2
  fi
}

udp_port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -lun 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$" ) { found=1 } END { exit !found }'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lun 2>/dev/null | awk -v port="$port" '$4 ~ (":" port "$" ) { found=1 } END { exit !found }'
  else
    echo "Ошибка: для проверки портов нужен ss или netstat." >&2
    return 2
  fi
}

restore_previous_containers() {
  if container_exists "$HBBS_BACKUP"; then docker rename "$HBBS_BACKUP" "$HBBS" >/dev/null 2>&1 || true; fi
  if container_exists "$HBBR_BACKUP"; then docker rename "$HBBR_BACKUP" "$HBBR" >/dev/null 2>&1 || true; fi
  if [ "$PREVIOUS_HBBS_RUNNING" = 1 ] && container_exists "$HBBS"; then docker start "$HBBS" >/dev/null 2>&1 || true; fi
  if [ "$PREVIOUS_HBBR_RUNNING" = 1 ] && container_exists "$HBBR"; then docker start "$HBBR" >/dev/null 2>&1 || true; fi
}

service_operational() {
  container_running "$HBBS" && container_running "$HBBR" \
    && tcp_port_listening 21115 && tcp_port_listening 21116 && tcp_port_listening 21117 && udp_port_listening 21116 || return 1
  if [ "$ENABLE_WS" = 1 ]; then
    tcp_port_listening 21118 && tcp_port_listening 21119 || return 1
  fi
  return 0
}

restored_service_operational() {
  local attempt
  for attempt in $(seq 1 10); do
    if service_operational; then
      return 0
    fi
    sleep 1
  done
  return 1
}
cleanup_install() {
  local result=$?
  trap - EXIT
  if [ "$INSTALL_ACTIVE" = 1 ] && [ "$result" -ne 0 ]; then
    if [ "$REPLACEMENT_STARTED" = 1 ]; then
      for name in "$HBBS" "$HBBR"; do
        if container_exists "$name" && container_managed "$name"; then docker rm -f "$name" >/dev/null 2>&1 || true; fi
      done
    fi
    restore_previous_containers
    if [ "$FIREWALL_TOUCHED" = 1 ]; then
      if [ "$HAD_PREVIOUS_CONTAINERS" = 0 ]; then
        rollback_install_firewall
      elif ! restored_service_operational; then
        rollback_install_firewall
      fi
    fi
    rm -f "$MARKER.new" 2>/dev/null || true
    if [ "$DATA_TOUCHED" = 1 ] && [ "$PRESERVE_DATA" = 0 ]; then rm -rf "$RUSTDESK_DIR"; fi
  fi
  exit "$result"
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

public_key() {
  if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-rustdesk' "$MARKER" && [ -s "$RUSTDESK_DIR/id_ed25519.pub" ]; then
    tr -d '\r\n' < "$RUSTDESK_DIR/id_ed25519.pub"
  else
    printf '%s' '-'
  fi
}

configured_relay_host() {
  local host=''
  if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-rustdesk' "$MARKER"; then
    host=$(sed -n 's/^relay_host=//p' "$MARKER" 2>/dev/null | head -n 1 || true)
  fi
  if [ -z "$host" ] && container_managed "$HBBS"; then
    host=$(docker inspect -f '{{range .Args}}{{.}}{{"\n"}}{{end}}' "$HBBS" 2>/dev/null \
      | awk '$0 == "-r" { getline; sub(/:21117$/, ""); print; exit }' || true)
  fi
  if [ -n "$host" ]; then printf '%s' "$host"; else printf '%s' '-'; fi
}

case "$MODE" in
  install|update)
    [ -n "$RELAY_HOST" ] || { echo "Ошибка: адрес relay-сервера не задан." >&2; exit 1; }
    if [ -e "$RUSTDESK_DIR" ] && { [ ! -f "$MARKER" ] || ! grep -Fxq 'managed_by=dementia-panel-rustdesk' "$MARKER"; }; then
      echo "Ошибка: каталог $RUSTDESK_DIR существует, но не принадлежит панели." >&2
      exit 1
    fi
    if command -v docker >/dev/null 2>&1; then check_container_names; fi
    ensure_docker
    check_container_names
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi
    echo "Загрузка официального образа RustDesk Server..."
    if command -v timeout >/dev/null 2>&1; then
      timeout -s TERM -k 30 1080 docker pull "$IMAGE"
    else
      docker pull "$IMAGE"
    fi

    if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-rustdesk' "$MARKER" && [ -s "$RUSTDESK_DIR/id_ed25519.pub" ]; then
      PRESERVE_DATA=1
    fi
    if container_exists "$HBBS" || container_exists "$HBBR"; then HAD_PREVIOUS_CONTAINERS=1; fi
    if container_managed "$HBBS" && container_running "$HBBS"; then PREVIOUS_HBBS_RUNNING=1; fi
    if container_managed "$HBBR" && container_running "$HBBR"; then PREVIOUS_HBBR_RUNNING=1; fi
    INSTALL_ACTIVE=1
    trap cleanup_install EXIT

    if [ "$PREVIOUS_HBBS_RUNNING" = 1 ]; then docker stop "$HBBS" >/dev/null; fi
    if [ "$PREVIOUS_HBBR_RUNNING" = 1 ]; then docker stop "$HBBR" >/dev/null; fi
    TCP_CHECK_PORTS="21115 21116 21117"
    if [ "$ENABLE_WS" = 1 ]; then TCP_CHECK_PORTS="$TCP_CHECK_PORTS 21118 21119"; fi
    for port in $TCP_CHECK_PORTS; do
      if tcp_port_listening "$port"; then
        echo "Ошибка: TCP-порт $port уже занят." >&2
        exit 1
      fi
    done
    if udp_port_listening 21116; then
      echo "Ошибка: UDP-порт 21116 уже занят." >&2
      exit 1
    fi

    if container_exists "$HBBS"; then docker rename "$HBBS" "$HBBS_BACKUP" >/dev/null; fi
    if container_exists "$HBBR"; then docker rename "$HBBR" "$HBBR_BACKUP" >/dev/null; fi
    REPLACEMENT_STARTED=1

    DATA_TOUCHED=1
    mkdir -p "$RUSTDESK_DIR"
    chmod 700 "$RUSTDESK_DIR"
    printf 'managed_by=dementia-panel-rustdesk\nimage=%s\nrelay_host=%s\nencrypted_only=%s\nalways_use_relay=%s\nenable_ws=%s\n' "$IMAGE" "$RELAY_HOST" "$ENCRYPTED_ONLY" "$ALWAYS_USE_RELAY" "$ENABLE_WS" > "$MARKER.new"
    chmod 600 "$MARKER.new"
    [ -f "$RUSTDESK_DIR/firewall-state" ] || printf 'ufw_tcp_added=0\nufw_udp_added=0\nufw_ws_tcp_added=0\nfirewalld_tcp_added=0\nfirewalld_udp_added=0\nfirewalld_ws_tcp_added=0\n' > "$RUSTDESK_DIR/firewall-state"
    chmod 600 "$RUSTDESK_DIR/firewall-state"
    snapshot_install_firewall
    FIREWALL_TOUCHED=1
    open_firewall
    HBBS_ENV=()
    HBBR_ENV=()
    KEY_ARGS=()
    if [ "$ENCRYPTED_ONLY" = 1 ]; then
      HBBS_ENV+=(-e ENCRYPTED_ONLY=1)
      HBBR_ENV+=(-e ENCRYPTED_ONLY=1)
      KEY_ARGS+=(-k _)
    fi
    if [ "$ALWAYS_USE_RELAY" = 1 ]; then HBBS_ENV+=(-e ALWAYS_USE_RELAY=Y); fi
    docker run -d --name "$HBBR" --label "$LABEL_KEY=$LABEL_VALUE" --label io.dementia-panel.component=hbbr --restart always --network host --cap-drop ALL ${HBBR_ENV[@]+"${HBBR_ENV[@]}"} -v "$RUSTDESK_DIR:/root" "$IMAGE" hbbr ${KEY_ARGS[@]+"${KEY_ARGS[@]}"} >/dev/null
    docker run -d --name "$HBBS" --label "$LABEL_KEY=$LABEL_VALUE" --label io.dementia-panel.component=hbbs --restart always --network host --cap-drop ALL ${HBBS_ENV[@]+"${HBBS_ENV[@]}"} -v "$RUSTDESK_DIR:/root" "$IMAGE" hbbs -r "$RELAY_HOST:21117" ${KEY_ARGS[@]+"${KEY_ARGS[@]}"} >/dev/null
    for _ in $(seq 1 30); do
      if [ -s "$RUSTDESK_DIR/id_ed25519.pub" ] && service_operational; then
        key=$(public_key)
        [ "$key" != '-' ] || { echo "Ошибка: не найден публичный ключ RustDesk." >&2; exit 1; }
        chmod 600 "$RUSTDESK_DIR/id_ed25519" 2>/dev/null || true
        chmod 644 "$RUSTDESK_DIR/id_ed25519.pub" 2>/dev/null || true
        if [ "$ENABLE_WS" != 1 ]; then close_ws_firewall; fi
        mv -f "$MARKER.new" "$MARKER"
        for name in "$HBBS_BACKUP" "$HBBR_BACKUP"; do
          if container_exists "$name"; then docker rm "$name" >/dev/null 2>&1 || true; fi
        done
        INSTALL_ACTIVE=0
        printf '%s\n%s\n' '---DEMENTIA_RUSTDESK_OK---' "$key"
        exit 0
      fi
      sleep 1
    done
    echo "Ошибка: RustDesk не запустился или не слушает нужные порты. Журналы контейнеров:" >&2
    docker logs --tail 30 "$HBBS" >&2 || true
    docker logs --tail 30 "$HBBR" >&2 || true
    exit 1
    ;;
  restart)
    if ! command -v docker >/dev/null 2>&1; then
      echo "Ошибка: Docker не установлен на ноде." >&2
      exit 1
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_names
    if ! container_managed "$HBBS" || ! container_managed "$HBBR"; then
      echo "Ошибка: RustDesk Server не установлен панелью на этой ноде." >&2
      exit 1
    fi
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi
    docker restart "$HBBS" >/dev/null
    docker restart "$HBBR" >/dev/null
    for _ in $(seq 1 30); do
      if service_operational; then
        printf '%s\n' '---DEMENTIA_RUSTDESK_RESTARTED---'
        exit 0
      fi
      sleep 1
    done
    echo "Ошибка: RustDesk не запустился после перезапуска. Журналы контейнеров:" >&2
    docker logs --tail 30 "$HBBS" >&2 || true
    docker logs --tail 30 "$HBBR" >&2 || true
    exit 1
    ;;
  logs)
    if ! command -v docker >/dev/null 2>&1; then
      echo "Ошибка: Docker не установлен на ноде." >&2
      exit 1
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_names
    if ! container_managed "$HBBS" || ! container_managed "$HBBR"; then
      echo "Ошибка: RustDesk Server не установлен панелью на этой ноде." >&2
      exit 1
    fi
    hbbs_logs=$(docker logs --tail 100 "$HBBS" 2>&1 || true)
    hbbr_logs=$(docker logs --tail 100 "$HBBR" 2>&1 || true)
    hbbs_logs=$(printf '%s' "$hbbs_logs" | base64 | tr -d '\r\n')
    hbbr_logs=$(printf '%s' "$hbbr_logs" | base64 | tr -d '\r\n')
    printf '%s\n' '---DEMENTIA_RUSTDESK_LOGS---' "hbbs=$hbbs_logs" "hbbr=$hbbr_logs" '---END_DEMENTIA_RUSTDESK_LOGS---'
    ;;
  rotate-key)
    if ! command -v docker >/dev/null 2>&1; then
      echo "Ошибка: Docker не установлен на ноде." >&2
      exit 1
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_names
    if ! container_managed "$HBBS" || ! container_managed "$HBBR"; then
      echo "Ошибка: RustDesk Server не установлен панелью на этой ноде." >&2
      exit 1
    fi
    if [ ! -f "$MARKER" ] || ! grep -Fxq 'managed_by=dementia-panel-rustdesk' "$MARKER"; then
      echo "Ошибка: данные RustDesk не принадлежат панели." >&2
      exit 1
    fi
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
      echo "Ошибка: для проверки портов нужен ss или netstat." >&2
      exit 1
    fi
    HAS_PRIVATE_KEY=0
    HAS_PUBLIC_KEY=0
    if [ -f "$RUSTDESK_DIR/id_ed25519" ]; then
      cp -a "$RUSTDESK_DIR/id_ed25519" "$RUSTDESK_DIR/id_ed25519.rotate-backup"
      HAS_PRIVATE_KEY=1
    fi
    if [ -f "$RUSTDESK_DIR/id_ed25519.pub" ]; then
      cp -a "$RUSTDESK_DIR/id_ed25519.pub" "$RUSTDESK_DIR/id_ed25519.pub.rotate-backup"
      HAS_PUBLIC_KEY=1
    fi
    restore_key_backup() {
      rm -f "$RUSTDESK_DIR/id_ed25519" "$RUSTDESK_DIR/id_ed25519.pub"
      if [ "$HAS_PRIVATE_KEY" = 1 ]; then cp -a "$RUSTDESK_DIR/id_ed25519.rotate-backup" "$RUSTDESK_DIR/id_ed25519" 2>/dev/null || true; fi
      if [ "$HAS_PUBLIC_KEY" = 1 ]; then cp -a "$RUSTDESK_DIR/id_ed25519.pub.rotate-backup" "$RUSTDESK_DIR/id_ed25519.pub" 2>/dev/null || true; fi
      rm -f "$RUSTDESK_DIR/id_ed25519.rotate-backup" "$RUSTDESK_DIR/id_ed25519.pub.rotate-backup"
      docker start "$HBBS" >/dev/null 2>&1 || true
      docker start "$HBBR" >/dev/null 2>&1 || true
    }
    docker stop "$HBBS" "$HBBR" >/dev/null 2>&1 || true
    rm -f "$RUSTDESK_DIR/id_ed25519" "$RUSTDESK_DIR/id_ed25519.pub"
    if ! docker start "$HBBS" >/dev/null 2>&1; then
      echo "Ошибка: не удалось запустить hbbs для генерации нового ключа." >&2
      restore_key_backup
      exit 1
    fi
    key_file_ready=0
    for _ in $(seq 1 20); do
      if [ -s "$RUSTDESK_DIR/id_ed25519.pub" ]; then
        key_file_ready=1
        break
      fi
      sleep 1
    done
    if [ "$key_file_ready" != 1 ]; then
      echo "Ошибка: hbbs не создал новый публичный ключ RustDesk." >&2
      restore_key_backup
      exit 1
    fi
    if ! docker start "$HBBR" >/dev/null 2>&1; then
      echo "Ошибка: не удалось запустить hbbr после ротации ключа." >&2
      restore_key_backup
      exit 1
    fi
    for _ in $(seq 1 30); do
      if service_operational; then
        key=$(public_key)
        if [ "$key" != '-' ]; then
          chmod 600 "$RUSTDESK_DIR/id_ed25519" 2>/dev/null || true
          chmod 644 "$RUSTDESK_DIR/id_ed25519.pub" 2>/dev/null || true
          rm -f "$RUSTDESK_DIR/id_ed25519.rotate-backup" "$RUSTDESK_DIR/id_ed25519.pub.rotate-backup"
          printf '%s\n%s\n' '---DEMENTIA_RUSTDESK_KEY_ROTATED---' "$key"
          exit 0
        fi
      fi
      sleep 1
    done
    echo "Ошибка: RustDesk не запустился после ротации ключа. Журналы контейнеров:" >&2
    docker logs --tail 30 "$HBBS" >&2 || true
    docker logs --tail 30 "$HBBR" >&2 || true
    restore_key_backup
    exit 1
    ;;
  status)
    if ! command -v docker >/dev/null 2>&1; then
      printf '%s\n' '---DEMENTIA_RUSTDESK_STATUS---' 'hbbs=missing' 'hbbr=missing' 'public_key=-' '---END_DEMENTIA_RUSTDESK_STATUS---'
      exit 0
    fi
    docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
    check_container_names
    for name in "$HBBS" "$HBBR"; do
      if container_managed "$name"; then
        if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || true)" = true ]; then state=running; else state=stopped; fi
      else
        state=missing
      fi
      if [ "$name" = "$HBBS" ]; then hbbs_state=$state; else hbbr_state=$state; fi
    done
    if [ "$hbbs_state" = missing ] && [ "$hbbr_state" = missing ]; then
      key=-
      configured_relay=-
    else
      key=$(public_key)
      configured_relay=$(configured_relay_host)
    fi
    printf '%s\n' '---DEMENTIA_RUSTDESK_STATUS---' "hbbs=$hbbs_state" "hbbr=$hbbr_state" "public_key=$key" "relay_host=$configured_relay" '---END_DEMENTIA_RUSTDESK_STATUS---'
    ;;
  remove)
    if command -v docker >/dev/null 2>&1; then
      docker info >/dev/null 2>&1 || { echo "Ошибка: Docker не запущен на ноде." >&2; exit 1; }
      check_container_names
      for name in "$HBBS" "$HBBR"; do
        if container_managed "$name"; then docker rm -f "$name" >/dev/null; fi
      done
    fi
    if [ -f "$MARKER" ] && grep -Fxq 'managed_by=dementia-panel-rustdesk' "$MARKER"; then
      close_firewall
      rm -rf "$RUSTDESK_DIR"
    fi
    printf '%s\n' '---DEMENTIA_RUSTDESK_REMOVED---'
    ;;
esac
