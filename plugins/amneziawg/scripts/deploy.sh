#!/bin/bash
set -euo pipefail

# include shared/ufw.sh

# ==============================================================================
# Velafall Panel - AmneziaWG Remote Deployment Script
#
# Скрипт передаётся панелью через stdin (не сохраняется на диск) с переменными:
#   AWG_PORT      - UDP-порт AmneziaWG
#   AWG_NETWORK   - адрес сети туннеля (для NAT), например 10.8.0.0/24
#   AWG_CONF_B64  - полный awg0.conf (интерфейс + пиры) в base64
#   AWG_IMAGE     - Docker-образ AmneziaWG
#   PANEL_IP      - IP панели (исключается из блокировок fail2ban)
#   REPLACE_CONTAINER_ID - полный Docker ID проверенного ранее подключённого контейнера
# ==============================================================================

export DEBIAN_FRONTEND=noninteractive
umask 077

: "${AWG_PORT:?AWG_PORT не задан}"
: "${AWG_NETWORK:?AWG_NETWORK не задан}"
: "${AWG_CONF_B64:?AWG_CONF_B64 не задан}"

CONTAINER_NAME="amnezia-awg"
IMAGE_NAME="${AWG_IMAGE:-amneziavpn/amneziawg-go:latest}"
PANEL_IP="${PANEL_IP:-}"
AWG_DIR="/opt/amnezia/awg"
REPLACE_CONTAINER_ID="${REPLACE_CONTAINER_ID:-}"
BACKUP_CONTAINER="${CONTAINER_NAME}-rollback-$$"
CONF_BACKUP=""
ENV_BACKUP=""

echo "[1/7] Проверка системных требований и окружения..."
if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!"
  exit 1
fi

# Удаляем только проверенные ID: за время загрузки образа контейнер с этим именем мог смениться (инвариант 26).
if [ -n "$REPLACE_CONTAINER_ID" ] && ! [[ "$REPLACE_CONTAINER_ID" =~ ^[a-f0-9]{64}$ ]]; then
  echo "Ошибка: неверный ID заменяемого контейнера." >&2
  exit 1
fi
CURRENT_ID=""
if command -v docker >/dev/null 2>&1; then
  CURRENT_ID="$(docker container inspect -f '{{.Id}}' "$CONTAINER_NAME" 2>/dev/null || true)"
fi
if [ -n "$CURRENT_ID" ] && [ "$CURRENT_ID" != "$REPLACE_CONTAINER_ID" ]; then
  LABEL_MANAGED="$(docker inspect -f '{{.Config.Labels}}' "$CURRENT_ID" 2>/dev/null | grep -Fq 'io.dementia-panel.managed:amneziawg' && echo yes || true)"
  MOUNT_SRC="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/opt/amnezia/awg"}}{{.Source}}{{end}}{{end}}' "$CURRENT_ID" 2>/dev/null || true)"
  if [ "$LABEL_MANAGED" != "yes" ] && { [ ! -f "$AWG_DIR/demension.env" ] || [ "$MOUNT_SRC" != "$AWG_DIR" ]; }; then
    echo "Ошибка: контейнер $CONTAINER_NAME уже существует, но не похож на контейнер панели (нет метки io.dementia-panel.managed=amneziawg и файла $AWG_DIR/demension.env"
    echo "с монтированием $AWG_DIR) — это может быть контейнер приложения AmneziaVPN с чужими клиентами внутри."
    echo "Установка отменена до любых изменений. Подключите сервер сканированием или разберитесь с контейнером вручную."
    exit 1
  fi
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
if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "amd64" ]; then
  echo "Ошибка: архитектура $ARCH не поддерживается — образ $IMAGE_NAME собран только для amd64."
  exit 1
fi

echo "[2/7] Проверка и установка Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker не найден. Запуск автоматической установки Docker..."
  if [ "$PM" = "apt" ]; then
    apt-get update -y </dev/null
    apt-get install -y ca-certificates curl gnupg </dev/null
    install -m 0755 -d /etc/apt/keyrings
    OS_ID=$(. /etc/os-release && echo "$ID")
    OS_CODENAME=$(. /etc/os-release && echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")
    # Производные дистрибутивы (Mint, Pop!_OS и т.п.) используют репозиторий родительского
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
    # get.docker.com не поддерживает AlmaLinux — подключаем репозиторий Docker CE для EL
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

echo "[3/7] Настройка сетевого стека ядра (sysctl)..."
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-amneziawg.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv4.conf.all.src_valid_mark = 1
EOF
chmod 644 /etc/sysctl.d/99-amneziawg.conf
sysctl -p /etc/sysctl.d/99-amneziawg.conf >/dev/null 2>&1 || true

echo "[4/7] Загрузка официального образа AmneziaWG..."
# Без таймаута зависший реестр держит pull дольше SSH-сессии панели, и процесс остаётся бесхозным на ноде
if command -v timeout >/dev/null 2>&1; then
  timeout -s TERM -k 30 1080 docker pull "$IMAGE_NAME"
else
  docker pull "$IMAGE_NAME"
fi

echo "[5/7] Подготовка конфигурации AmneziaWG..."
mkdir -p "$AWG_DIR"
chmod 700 "$AWG_DIR"
if [ -f "$AWG_DIR/awg0.conf" ]; then
  cp -p "$AWG_DIR/awg0.conf" "$AWG_DIR/awg0.conf.rollback-$$"
  CONF_BACKUP="$AWG_DIR/awg0.conf.rollback-$$"
fi
if [ -f "$AWG_DIR/demension.env" ]; then
  cp -p "$AWG_DIR/demension.env" "$AWG_DIR/demension.env.rollback-$$"
  ENV_BACKUP="$AWG_DIR/demension.env.rollback-$$"
fi

rollback() {
  echo "Откат AmneziaWG к предыдущей рабочей конфигурации..." >&2
  if [ -z "$CURRENT_ID" ] || docker container inspect "$BACKUP_CONTAINER" >/dev/null 2>&1; then
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if [ -n "$CONF_BACKUP" ]; then mv -f "$CONF_BACKUP" "$AWG_DIR/awg0.conf"; else rm -f "$AWG_DIR/awg0.conf"; fi
  if [ -n "$ENV_BACKUP" ]; then mv -f "$ENV_BACKUP" "$AWG_DIR/demension.env"; else rm -f "$AWG_DIR/demension.env"; fi
  if docker container inspect "$BACKUP_CONTAINER" >/dev/null 2>&1; then
    docker rename "$BACKUP_CONTAINER" "$CONTAINER_NAME" >/dev/null 2>&1 || true
    docker start "$CONTAINER_NAME" >/dev/null 2>&1 || true
  elif [ -n "$CURRENT_ID" ]; then
    docker start "$CURRENT_ID" >/dev/null 2>&1 || true
  fi
  exit 1
}

echo "$AWG_CONF_B64" | base64 -d > "$AWG_DIR/awg0.conf.new"
mv -f "$AWG_DIR/awg0.conf.new" "$AWG_DIR/awg0.conf"
printf 'AWG_NETWORK=%s\nAWG_PORT=%s\n' "$AWG_NETWORK" "$AWG_PORT" > "$AWG_DIR/demension.env"
# Устаревшие файлы ключей от предыдущих версий панели
rm -f "$AWG_DIR"/wireguard_*.key

# Скрипт запуска внутри контейнера (POSIX sh: образ может не содержать bash).
# Правила iptables добавляются идемпотентно, чтобы не дублироваться при перезапусках.
cat > "$AWG_DIR/start.sh" <<'EOF'
#!/bin/sh
set -e
. /opt/amnezia/awg/demension.env

rule() {
  table="$1"; shift
  iptables -t "$table" -C "$@" 2>/dev/null || iptables -t "$table" -A "$@"
}

awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null || true
awg-quick up /opt/amnezia/awg/awg0.conf

rule filter INPUT -i awg0 -j ACCEPT
rule filter FORWARD -i awg0 -j ACCEPT
rule filter OUTPUT -o awg0 -j ACCEPT
rule filter FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
rule nat POSTROUTING -s "$AWG_NETWORK" -j MASQUERADE

echo "AmneziaWG interface awg0 started (network $AWG_NETWORK, port $AWG_PORT)."
trap 'awg-quick down /opt/amnezia/awg/awg0.conf; exit 0' TERM INT
while true; do sleep 3600 & wait $!; done
EOF
chmod 700 "$AWG_DIR/start.sh"

if [ -n "$CURRENT_ID" ]; then
  echo "Остановка и сохранение старого контейнера $CONTAINER_NAME для rollback..."
  docker stop "$CURRENT_ID" >/dev/null 2>&1 || true
  if ! docker rename "$CURRENT_ID" "$BACKUP_CONTAINER" >/dev/null; then
    echo "Ошибка: не удалось переименовать текущий контейнер для rollback." >&2
    rollback
  fi
fi

# Ранее подключённый контейнер другого имени (например, amnezia-awg2 приложения Amnezia) занимает тот же порт
if [ -n "$REPLACE_CONTAINER_ID" ] && [ "$REPLACE_CONTAINER_ID" != "$CURRENT_ID" ]; then
  echo "Удаление ранее подключённого контейнера..."
  docker rm -f "$REPLACE_CONTAINER_ID" >/dev/null
fi

echo "[6/7] Запуск контейнера $CONTAINER_NAME..."
if ! docker run -d \
  --name "$CONTAINER_NAME" \
  --restart always \
  --label io.dementia-panel.managed=amneziawg \
  --cap-add=NET_ADMIN \
  --cap-add=SYS_MODULE \
  --device /dev/net/tun:/dev/net/tun \
  -p "${AWG_PORT}:${AWG_PORT}/udp" \
  -v /lib/modules:/lib/modules:ro \
  -v "$AWG_DIR:$AWG_DIR" \
  --sysctl="net.ipv4.conf.all.src_valid_mark=1" \
  --sysctl="net.ipv4.ip_forward=1" \
  --entrypoint "$AWG_DIR/start.sh" \
  "$IMAGE_NAME" >/dev/null; then
  echo "Ошибка: не удалось запустить новый контейнер AmneziaWG." >&2
  rollback
fi

# Открытие UDP-порта в активном фаерволе хоста
if command -v ufw >/dev/null 2>&1 && ufw_active; then
  ufw allow "${AWG_PORT}/udp" >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="${AWG_PORT}/udp" >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

echo "[7/7] Настройка защиты SSH от перебора паролей (fail2ban)..."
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

# Ожидание поднятия интерфейса
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if docker exec "$CONTAINER_NAME" awg show awg0 >/dev/null 2>&1; then
    if docker container inspect "$BACKUP_CONTAINER" >/dev/null 2>&1; then
      docker rm -f "$BACKUP_CONTAINER" >/dev/null 2>&1 || true
    fi
    rm -f "$AWG_DIR/awg0.conf.rollback-$$" "$AWG_DIR/demension.env.rollback-$$"
    echo "================================================================="
    echo "🎉 УСПЕХ: AmneziaWG успешно запущен и работает!"
    echo "================================================================="
    echo "---DEMENTIA_OK---"
    exit 0
  fi
  sleep 2
done

echo "Ошибка: интерфейс awg0 не поднялся. Логи контейнера:"
docker logs --tail 30 "$CONTAINER_NAME" 2>&1 || true
rollback
