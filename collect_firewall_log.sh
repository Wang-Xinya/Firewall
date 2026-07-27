#!/usr/bin/env bash
set -euo pipefail

LOG_FILE="${1:-/var/log/firewall.log}"

if [[ ${EUID} -ne 0 ]]; then
    echo "Please run as root: sudo $0 [log-file]" >&2
    exit 1
fi

mkdir -p "$(dirname "$LOG_FILE")"
touch "$LOG_FILE"
chmod 0640 "$LOG_FILE"

echo "Collecting FWLOG messages into $LOG_FILE"
echo "Press Ctrl+C to stop."

dmesg --follow --human | grep --line-buffered 'FWLOG' | tee -a "$LOG_FILE"
