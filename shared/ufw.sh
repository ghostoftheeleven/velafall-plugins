# Read the whole report. An early exit after a match can give ufw SIGPIPE
# and turn a successful lookup into a failure under Bash pipefail.
ufw_active() {
  ufw status 2>/dev/null | awk '/Status: active/ { active=1 } END { exit !active }'
}

ufw_has_rule() {
  ufw status 2>/dev/null | awk -v rule="$1" 'NR > 2 && $1 == rule { found=1 } END { exit !found }'
}
