#!/bin/bash
set -euo pipefail
CONTAINER="${ADGUARD_CONTAINER:-dementia-adguard-home}"
LABEL_KEY=io.dementia-panel.managed
LABEL_VALUE=adguard-home
if ! docker container inspect "$CONTAINER" >/dev/null 2>&1; then
  echo "Ошибка: контейнер AdGuard Home не найден." >&2
  exit 1
fi
if [ "$(docker container inspect --format "{{ index .Config.Labels \"$LABEL_KEY\" }}" "$CONTAINER" 2>/dev/null || true)" != "$LABEL_VALUE" ]; then
  echo "Ошибка: контейнер AdGuard Home не принадлежит панели." >&2
  exit 1
fi
docker restart "$CONTAINER" >/dev/null
printf '%s\n' '---DEMENTIA_ADGUARD_RESTARTED---'
