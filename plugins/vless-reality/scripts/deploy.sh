#!/bin/bash
set -euo pipefail

# include shared/ufw.sh

# ==============================================================================
# Velafall Panel - Xray (VLESS + Reality) Remote Deployment Script
#
# Скрипт передаётся панелью через stdin (не сохраняется на диск) с переменными:
#   VLESS_PORT      - TCP-порт Xray (VLESS)
#   XRAY_CONF_B64   - полный config.json в base64
#   XRAY_IMAGE      - Docker-образ Xray-core
#   XRAY_CONTAINER  - имя контейнера (по умолчанию dementia-xray)
#   XRAY_CONF_DIR   - каталог конфигурации (по умолчанию /opt/dementia-xray)
#   XRAY_CDN_PORT   - TCP-порт входа через CDN (VLESS + XHTTP + TLS), пусто — входа нет
#   PANEL_IP        - IP панели (исключается из блокировок fail2ban)
# ==============================================================================

export DEBIAN_FRONTEND=noninteractive
umask 077

: "${VLESS_PORT:?VLESS_PORT не задан}"
: "${XRAY_CONF_B64:?XRAY_CONF_B64 не задан}"

CONTAINER_NAME="${XRAY_CONTAINER:-dementia-xray}"
IMAGE_NAME="${XRAY_IMAGE:-ghcr.io/xtls/xray-core:26.11.9}"
PANEL_IP="${PANEL_IP:-}"
XRAY_DIR="${XRAY_CONF_DIR:-/opt/dementia-xray}"
CDN_PORT="${XRAY_CDN_PORT:-}"
BACKUP_CONTAINER="${CONTAINER_NAME}.rollback-$$"
CONFIG_BACKUP="$XRAY_DIR/config.json.rollback-$$"
ENV_BACKUP="$XRAY_DIR/dementia.env.rollback-$$"
FIREWALL_STATE="$XRAY_DIR/firewall-state"
FIREWALL_BACKUP="$XRAY_DIR/firewall-state.rollback-$$"
XRAY_DIR_CREATED=0
DEPLOY_ACTIVE=0
BACKUPS_READY=0
CONFIG_ENV_TOUCHED=0
PREVIOUS_CONTAINER_RUNNING=0
CONTAINER_RENAMED=0
REPLACEMENT_CREATE_ATTEMPTED=0
FIREWALL_TOUCHED=0
FIREWALLD_RELOAD=0
ADDED_UFW_PORTS=""
ADDED_FIREWALLD_PORTS=""
case "$CDN_PORT" in
  "") ;;
  *[!0-9]*) echo "Ошибка: XRAY_CDN_PORT должен быть числом"; exit 1 ;;
esac

case "$CONTAINER_NAME" in
  amnezia*)
    echo "Ошибка: запрещено использовать имя $CONTAINER_NAME (контейнеры amnezia-* принадлежат AmneziaWG)!"
    exit 1
    ;;
esac

echo "[1/6] Проверка системных требований и окружения..."
if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!"
  exit 1
fi

container_name_exists() {
  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "$1"
}

container_exists() {
  container_name_exists "$CONTAINER_NAME"
}

container_running() {
  [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" = "true" ]
}

container_label_managed() {
  docker inspect --format '{{.Config.Labels}}' "$CONTAINER_NAME" 2>/dev/null | grep -Fq 'io.dementia-panel.managed:vless-reality'
}

container_mounts_xray_dir() {
  docker inspect --format '{{range .Mounts}}{{.Source}} {{.Destination}}{{"\n"}}{{end}}' "$CONTAINER_NAME" 2>/dev/null | grep -Fxq "$XRAY_DIR /etc/xray"
}

container_owned() {
  container_label_managed || { [ -f "$XRAY_DIR/dementia.env" ] && container_mounts_xray_dir; }
}

backup_file_if_present() {
  local source="$1" backup="$2"
  if [ -f "$source" ]; then
    rm -f "$backup.tmp"
    cp -a "$source" "$backup.tmp"
    mv -f "$backup.tmp" "$backup"
  fi
}

backup_runtime_files() {
  backup_file_if_present "$XRAY_DIR/config.json" "$CONFIG_BACKUP"
  backup_file_if_present "$XRAY_DIR/dementia.env" "$ENV_BACKUP"
  backup_file_if_present "$FIREWALL_STATE" "$FIREWALL_BACKUP"
}

restore_backup_file() {
  local target="$1" backup="$2"
  rm -f "$target" 2>/dev/null || true
  if [ -f "$backup" ]; then
    mv -f "$backup" "$target" 2>/dev/null || true
  fi
}

discard_runtime_backups() {
  rm -f "$CONFIG_BACKUP" "$ENV_BACKUP" "$FIREWALL_BACKUP" 2>/dev/null || true
}

rollback_firewall() {
  local port reload_firewalld=0
  if command -v ufw >/dev/null 2>&1; then
    for port in $ADDED_UFW_PORTS; do
      ufw --force delete allow "${port}/tcp" >/dev/null 2>&1 || true
    done
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    for port in $ADDED_FIREWALLD_PORTS; do
      firewall-cmd --permanent --remove-port="${port}/tcp" >/dev/null 2>&1 || true
      reload_firewalld=1
    done
    if [ "$reload_firewalld" = 1 ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi
  fi
  restore_backup_file "$FIREWALL_STATE" "$FIREWALL_BACKUP"
}

restore_previous_container() {
  if [ "$CONTAINER_RENAMED" = 1 ] || [ "$REPLACEMENT_CREATE_ATTEMPTED" = 1 ]; then
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if container_name_exists "$BACKUP_CONTAINER"; then
    docker rename "$BACKUP_CONTAINER" "$CONTAINER_NAME" >/dev/null 2>&1 || echo "Предупреждение: не удалось вернуть имя старого контейнера $CONTAINER_NAME." >&2
  fi
  if [ "$PREVIOUS_CONTAINER_RUNNING" = 1 ] && container_exists; then
    docker start "$CONTAINER_NAME" >/dev/null 2>&1 || echo "Предупреждение: не удалось запустить восстановленный контейнер $CONTAINER_NAME." >&2
  fi
}

cleanup_deploy() {
  local result=$?
  trap - EXIT
  if [ "$DEPLOY_ACTIVE" = 1 ] && [ "$result" -ne 0 ]; then
    echo "Откат изменений Xray: восстановление предыдущей конфигурации, контейнера и правил фаервола..." >&2
    if [ "$BACKUPS_READY" = 1 ]; then
      if [ "$CONFIG_ENV_TOUCHED" = 1 ]; then
        restore_backup_file "$XRAY_DIR/config.json" "$CONFIG_BACKUP"
        restore_backup_file "$XRAY_DIR/dementia.env" "$ENV_BACKUP"
      fi
      if [ "$FIREWALL_TOUCHED" = 1 ]; then rollback_firewall; fi
    fi
    restore_previous_container
    if [ "$CONFIG_ENV_TOUCHED" = 0 ]; then rm -f "$CONFIG_BACKUP" "$ENV_BACKUP" 2>/dev/null || true; fi
    if [ "$FIREWALL_TOUCHED" = 0 ]; then rm -f "$FIREWALL_BACKUP" 2>/dev/null || true; fi
    rm -f "$XRAY_DIR/config.new.json" "$XRAY_DIR/dementia.env.new" "$FIREWALL_STATE.new" "$CONFIG_BACKUP.tmp" "$ENV_BACKUP.tmp" "$FIREWALL_BACKUP.tmp" 2>/dev/null || true
    if [ "$XRAY_DIR_CREATED" = 1 ]; then rmdir "$XRAY_DIR" 2>/dev/null || true; fi
  fi
  exit "$result"
}

finalize_deploy() {
  if container_name_exists "$BACKUP_CONTAINER"; then docker rm -f "$BACKUP_CONTAINER" >/dev/null 2>&1 || true; fi
  discard_runtime_backups
  DEPLOY_ACTIVE=0
}

# Контейнер с нашим именем, но без метки панели и признаков legacy-установки — чужой: ничего не меняем (проверка до любых изменений на хосте)
if command -v docker >/dev/null 2>&1 && container_exists && ! container_owned; then
  echo "Ошибка: контейнер $CONTAINER_NAME уже существует, но не принадлежит панели — удалите его вручную."
  exit 1
fi

# Detect package manager
if command -v apt-get >/dev/null 2>&1; then
  PM="apt"
elif command -v dnf >/dev/null 2>&1; then
  PM="dnf"
elif command -v yum >/dev/null 2>&1; then
  PM="yum"
else
  echo "Предупреждение: неизвестный менеджер пакетов. Попытка продолжить..."
  PM="unknown"
fi

ARCH=$(uname -m)
if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "amd64" ] && [ "$ARCH" != "aarch64" ] && [ "$ARCH" != "arm64" ]; then
  echo "Ошибка: архитектура $ARCH не поддерживается — образ $IMAGE_NAME поддерживает amd64 и arm64."
  exit 1
fi

echo "[2/6] Проверка и установка Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker не найден. Запуск автоматической установки Docker..."
  if [ "$PM" = "apt" ]; then
    apt-get update -y </dev/null
    apt-get install -y ca-certificates curl gnupg </dev/null
    install -m 0755 -d /etc/apt/keyrings
    OS_ID=$(. /etc/os-release && echo "$ID")
    OS_CODENAME=$(. /etc/os-release && echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")
    case "$OS_ID" in
      ubuntu|debian) ;;
      *) if grep -qi ubuntu /etc/os-release; then OS_ID=ubuntu; else OS_ID=debian; fi ;;
    esac
    curl -fsSL "https://download.docker.com/linux/${OS_ID}/gpg" | gpg --dearmor -o /etc/apt/keyrings/docker.gpg --yes
    chmod a+r /etc/apt/keyrings/docker.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${OS_ID} ${OS_CODENAME} stable" > /etc/apt/sources.list.d/docker.list
    chmod 644 /etc/apt/sources.list.d/docker.list
    apt-get update -y </dev/null
    apt-get install -y docker-ce docker-ce-cli containerd.io </dev/null
  elif [ "$PM" = "dnf" ] || [ "$PM" = "yum" ]; then
    $PM install -y dnf-plugins-core </dev/null >/dev/null 2>&1 || $PM install -y yum-utils </dev/null >/dev/null 2>&1 || true
    if command -v dnf >/dev/null 2>&1; then
      dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
    else
      yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
    fi
    $PM install -y docker-ce docker-ce-cli containerd.io </dev/null
  else
    curl -fsSL https://get.docker.com | sh
  fi
  # На хостах без systemd (OpenVZ/LXC-шаблоны, WSL) systemctl нет или она не работает, а dockerd уже может быть запущен
  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now docker </dev/null 2>/dev/null || echo "Предупреждение: systemctl enable --now docker завершился с ошибкой"
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "Ошибка: Docker установлен, но не запущен. На OpenVZ/LXC без systemd запустите dockerd вручную или выберите хостинг с KVM."
    exit 1
  fi
  echo "Docker успешно установлен!"
else
  echo "Docker уже установлен: $(docker --version)"
fi

echo "[3/6] Загрузка официального образа Xray-core..."
# Без таймаута зависший реестр держит pull дольше SSH-сессии панели, и процесс остаётся бесхозным на ноде
if command -v timeout >/dev/null 2>&1; then
  timeout -s TERM -k 30 1080 docker pull "$IMAGE_NAME"
else
  docker pull "$IMAGE_NAME"
fi

echo "[4/6] Подготовка конфигурации Xray-core..."
if [ ! -d "$XRAY_DIR" ]; then XRAY_DIR_CREATED=1; fi
mkdir -p "$XRAY_DIR"
DEPLOY_ACTIVE=1
trap cleanup_deploy EXIT
backup_runtime_files
BACKUPS_READY=1
chmod 700 "$XRAY_DIR"
echo "$XRAY_CONF_B64" | base64 -d > "$XRAY_DIR/config.new.json"
chmod 600 "$XRAY_DIR/config.new.json"
# Образ distroless запускается не от root: конфиг 600 и порты < 1024 требуют --user 0:0
if ! docker run --rm --user 0:0 -v "$XRAY_DIR:/etc/xray:ro" "$IMAGE_NAME" run -test -c /etc/xray/config.new.json; then
  rm -f "$XRAY_DIR/config.new.json"
  echo "Ошибка: Xray отклонил сгенерированную конфигурацию, работающий контейнер не тронут."
  exit 1
fi

# Свой старый контейнер не удаляется: он останавливается и переименовывается в резервную копию только после успешной проверки новой конфигурации
if container_exists; then
  if ! container_owned; then
    echo "Ошибка: контейнер $CONTAINER_NAME не принадлежит панели, удаление запрещено."
    exit 1
  fi
  echo "Остановка и резервирование старого контейнера $CONTAINER_NAME..."
  if container_running "$CONTAINER_NAME"; then
    PREVIOUS_CONTAINER_RUNNING=1
    docker stop "$CONTAINER_NAME" >/dev/null
  fi
  docker rename "$CONTAINER_NAME" "$BACKUP_CONTAINER" >/dev/null
  CONTAINER_RENAMED=1
fi

mv -f "$XRAY_DIR/config.new.json" "$XRAY_DIR/config.json"
CONFIG_ENV_TOUCHED=1
printf 'VLESS_PORT=%s\nXRAY_IMAGE=%s\n' "$VLESS_PORT" "$IMAGE_NAME" > "$XRAY_DIR/dementia.env.new"
chmod 600 "$XRAY_DIR/dementia.env.new"
mv -f "$XRAY_DIR/dementia.env.new" "$XRAY_DIR/dementia.env"

echo "[5/6] Запуск контейнера $CONTAINER_NAME..."
REPLACEMENT_CREATE_ATTEMPTED=1
docker run -d \
  --name "$CONTAINER_NAME" \
  --restart always \
  --label io.dementia-panel.managed=vless-reality \
  --network host \
  --user 0:0 \
  -v "$XRAY_DIR:/etc/xray" \
  "$IMAGE_NAME" \
  run -c /etc/xray/config.json >/dev/null

# Открытие TCP-портов в активном фаерволе хоста; в firewall-state сохраняются только правила, добавленные панелью

set_firewall_state() {
  local key="$1" value="$2"
  if [ -f "$FIREWALL_STATE" ]; then
    sed "/^${key}=/d" "$FIREWALL_STATE" > "$FIREWALL_STATE.new"
  else
    : > "$FIREWALL_STATE.new"
  fi
  printf '%s=%s
' "$key" "$value" >> "$FIREWALL_STATE.new"
  chmod 600 "$FIREWALL_STATE.new"
  mv -f "$FIREWALL_STATE.new" "$FIREWALL_STATE"
}

ufw_tcp_rule_present() {
  command -v ufw >/dev/null 2>&1 && ufw_has_rule "${1}/tcp"
}

firewalld_tcp_rule_present() {
  command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && firewall-cmd --permanent --query-port="${1}/tcp" >/dev/null 2>&1
}

open_tcp_firewall_port() {
  local port="$1"
  case "$port" in
    ""|*[!0-9]*) return 0 ;;
  esac
  if command -v ufw >/dev/null 2>&1 && ufw_active; then
    if ! ufw_tcp_rule_present "$port"; then
      if ufw allow "${port}/tcp" >/dev/null 2>&1; then
        ADDED_UFW_PORTS="$ADDED_UFW_PORTS $port"
        set_firewall_state "ufw_tcp_${port}" 1
      fi
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewalld_tcp_rule_present "$port"; then
      if firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1; then
        ADDED_FIREWALLD_PORTS="$ADDED_FIREWALLD_PORTS $port"
        set_firewall_state "firewalld_tcp_${port}" 1
        FIREWALLD_RELOAD=1
      fi
    fi
  fi
}

[ -f "$FIREWALL_STATE" ] || : > "$FIREWALL_STATE"
chmod 600 "$FIREWALL_STATE"
FIREWALL_TOUCHED=1
for OPEN_PORT in "$VLESS_PORT" $CDN_PORT; do
  open_tcp_firewall_port "$OPEN_PORT"
done
if [ "$FIREWALLD_RELOAD" = 1 ]; then
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

echo "[6/6] Настройка защиты SSH от перебора паролей (fail2ban)..."
if ! command -v fail2ban-client >/dev/null 2>&1; then
  if [ "$PM" = "apt" ]; then
    apt-get install -y fail2ban </dev/null || true
  elif [ "$PM" = "dnf" ] || [ "$PM" = "yum" ]; then
    $PM install -y epel-release </dev/null >/dev/null 2>&1 || true
    $PM install -y fail2ban </dev/null || true
  fi
fi

if command -v fail2ban-client >/dev/null 2>&1; then
  SSH_PORT=$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}' || true)
  SSH_PORT=${SSH_PORT:-ssh}
  if [ -f /var/log/auth.log ] || [ -f /var/log/secure ]; then BACKEND=auto; else BACKEND=systemd; fi
  IGNORE_IP="127.0.0.1/8 ::1"
  case "$PANEL_IP" in
    *[!0-9a-fA-F.:]*|"") ;;
    *) IGNORE_IP="$IGNORE_IP $PANEL_IP" ;;
  esac
  mkdir -p /etc/fail2ban/jail.d
  rm -f /etc/fail2ban/jail.d/demension-sshd.local
  cat > /etc/fail2ban/jail.d/dementia-sshd.local <<EOF
[sshd]
enabled = true
port = ${SSH_PORT}
filter = sshd
backend = ${BACKEND}
ignoreip = ${IGNORE_IP}
maxretry = 4
findtime = 600
bantime = 86400
EOF
  chmod 644 /etc/fail2ban/jail.d/dementia-sshd.local
  systemctl enable fail2ban >/dev/null 2>&1 || true
  systemctl restart fail2ban >/dev/null 2>&1 || true
  echo "✓ Защита SSH (fail2ban) активирована (порт ${SSH_PORT}, maxretry=4, bantime=24h)"
fi

port_listening() {
  if command -v ss >/dev/null 2>&1; then
    if ss -tln 2>/dev/null | grep -Eq "[: ]${VLESS_PORT}\b"; then
      return 0
    fi
  fi
  if command -v netstat >/dev/null 2>&1; then
    if netstat -tln 2>/dev/null | grep -Eq "[: ]${VLESS_PORT}\b"; then
      return 0
    fi
  fi
  if (echo > "/dev/tcp/127.0.0.1/${VLESS_PORT}") >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

# Ожидание поднятия порта (до 20 с)
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if container_running "$CONTAINER_NAME" && port_listening; then
    finalize_deploy
    echo "================================================================="
    echo "🎉 УСПЕХ: Xray (VLESS) успешно запущен и слушает порт $VLESS_PORT!"
    echo "================================================================="
    echo "---DEMENTIA_OK---"
    exit 0
  fi
  sleep 2
done

echo "Ошибка: порт $VLESS_PORT не слушается спустя 20 с. Логи контейнера:"
docker logs --tail 30 "$CONTAINER_NAME" 2>&1 || true
exit 1
