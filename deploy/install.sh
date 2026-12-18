#!/bin/bash
# Install + start the Zaryab operator service as a systemd USER service.
# Usage:  bash deploy/install.sh            (install + enable + start)
#         bash deploy/install.sh stop       (stop + disable)
#         bash deploy/install.sh status
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT_NAME=zaryab-operator
UNIT_SRC="$ROOT/deploy/$UNIT_NAME.service"
UNIT_DST="$HOME/.config/systemd/user/$UNIT_NAME.service"

cmd="${1:-start}"

case "$cmd" in
  start|install)
    mkdir -p "$HOME/.config/systemd/user"
    cp "$UNIT_SRC" "$UNIT_DST"
    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT_NAME"
    sleep 1
    systemctl --user status "$UNIT_NAME" --no-pager || true
    echo
    echo "Operator UI:  http://127.0.0.1:8300"
    echo "Logs:         journalctl --user -u $UNIT_NAME -f"
    echo "Stop:         systemctl --user stop $UNIT_NAME"
    ;;
  stop)
    systemctl --user disable --now "$UNIT_NAME"
    echo "stopped + disabled"
    ;;
  status)
    systemctl --user status "$UNIT_NAME" --no-pager
    ;;
  logs)
    journalctl --user -u "$UNIT_NAME" -n 50 --no-pager
    ;;
  *)
    echo "usage: $0 [start|stop|status|logs]" >&2
    exit 1
    ;;
esac
