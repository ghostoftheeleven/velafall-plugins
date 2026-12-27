#!/bin/bash
set -euo pipefail
CERT_DIR=/opt/dementia-adguard-home/conf/certs
rm -f "$CERT_DIR/fullchain.pem" "$CERT_DIR/privkey.pem"
rmdir "$CERT_DIR" 2>/dev/null || true
printf '%s\n' '---DEMENTIA_ADGUARD_CERTS_REMOVED---'
