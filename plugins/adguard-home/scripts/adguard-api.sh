#!/bin/bash
set -euo pipefail
umask 077
API_METHOD="${ADGUARD_API_METHOD:-}"
API_PATH="${ADGUARD_API_PATH:-}"
API_BODY_B64="${ADGUARD_API_BODY_B64:-}"
AGH_DIR=/opt/dementia-adguard-home
CONTAINER=dementia-adguard-home
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=adguard-home
MARKER="$AGH_DIR/dementia.env"
SECRET_FILE="$AGH_DIR/admin.secret"

if [ "$EUID" -ne 0 ]; then
  echo "Ошибка: скрипт должен выполняться с правами root (sudo)!" >&2
  exit 1
fi
case "$API_METHOD" in GET|POST|PUT|DELETE) ;; *) echo "Ошибка: неподдерживаемый метод API AdGuard Home." >&2; exit 1 ;; esac
case "$API_PATH" in /control/*) ;; *) echo "Ошибка: некорректный путь API AdGuard Home." >&2; exit 1 ;; esac
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "Ошибка: Docker не запущен на ноде." >&2
  exit 1
fi
if ! docker container inspect "$CONTAINER" >/dev/null 2>&1; then
  echo "Ошибка: контейнер AdGuard Home не найден." >&2
  exit 1
fi
if [ "$(docker container inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$CONTAINER" 2>/dev/null || true)" != "$LABEL_VALUE" ]; then
  echo "Ошибка: контейнер AdGuard Home не принадлежит панели." >&2
  exit 1
fi
if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" != true ]; then
  echo "Ошибка: контейнер AdGuard Home не запущен." >&2
  exit 1
fi
if [ ! -s "$SECRET_FILE" ]; then
  echo "Ошибка: пароль администратора AdGuard Home не найден на ноде." >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "Ошибка: для обращения к API AdGuard Home нужен curl." >&2
  exit 1
fi

configured_web_port() {
  local port=8084
  if [ -f "$MARKER" ]; then
    port=$(sed -n 's/^web_port=//p' "$MARKER" 2>/dev/null | head -n 1 || true)
  fi
  if [[ "$port" =~ ^[0-9]+$ ]]; then printf '%s' "$port"; else printf '8084'; fi
}

container_ip() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER" 2>/dev/null | head -n 1 || true
}

api_request() {
  local method="$1" url="$2" body="${3:-}" secret=''
  secret=$(tr -d '\r\n' < "$SECRET_FILE")
  if [ -n "$body" ]; then
    printf 'user = "admin:%s"\n' "$secret" | curl -fsS --max-time 12 -K - -X "$method" -H 'Content-Type: application/json' -d "$body" "$url"
  else
    printf 'user = "admin:%s"\n' "$secret" | curl -fsS --max-time 12 -K - -X "$method" "$url"
  fi
}

CUR_PORT=$(configured_web_port)
BODY=''
if [ -n "$API_BODY_B64" ]; then
  if ! BODY=$(printf '%s' "$API_BODY_B64" | base64 -d 2>/dev/null); then
    echo "Ошибка: не удалось декодировать тело запроса API AdGuard Home." >&2
    exit 1
  fi
fi
if ! RESPONSE=$(api_request "$API_METHOD" "http://127.0.0.1:${CUR_PORT}${API_PATH}" "$BODY"); then
  echo "Ошибка: API AdGuard Home отклонил запрос ${API_METHOD} ${API_PATH}." >&2
  exit 1
fi
printf '%s\n' '---DEMENTIA_ADGUARD_API---'
printf 'response_json=%s\n' "$(printf '%s' "$RESPONSE" | tr -d '\r\n')"
printf '%s\n' '---END_DEMENTIA_ADGUARD_API---'
