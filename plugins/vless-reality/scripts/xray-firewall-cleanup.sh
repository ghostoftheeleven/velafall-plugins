#!/bin/sh
XRAY_DIR=/opt/dementia-xray
STATE="$XRAY_DIR/firewall-state"
NEED_RELOAD=0

if [ ! -f "$XRAY_DIR/dementia.env" ] || [ ! -f "$STATE" ]; then
  echo done
  exit 0
fi

while IFS='=' read -r key value; do
  [ "$value" = 1 ] || continue
  case "$key" in
    ufw_tcp_*)
      port="${key#ufw_tcp_}"
      case "$port" in *[!0-9]*|"") continue ;; esac
      if command -v ufw >/dev/null 2>&1; then
        ufw --force delete allow "${port}/tcp" >/dev/null 2>&1
      fi
      ;;
    firewalld_tcp_*)
      port="${key#firewalld_tcp_}"
      case "$port" in *[!0-9]*|"") continue ;; esac
      if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --permanent --remove-port="${port}/tcp" >/dev/null 2>&1
        NEED_RELOAD=1
      fi
      ;;
  esac
done < "$STATE"

if [ "$NEED_RELOAD" = 1 ] && command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --reload >/dev/null 2>&1
fi
rm -f "$STATE"
echo done
