#!/usr/bin/env bash
# Redeploy after `git pull`. Keeps .env and the saved tickets.
#   cd ~/cyber-incident-mcp && git pull && sudo ./deploy/update-vps.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR=/opt/cyber-incident-mcp
DATA_DIR=/var/lib/cyber-incident-mcp

# First update after the switch from Ironwatch: clear the old cyber tickets and add the outage file setting.
if [[ ! -f "$DATA_DIR/.service-desk" ]]; then
  rm -f "$DATA_DIR"/tickets.json "$DATA_DIR"/calls.json "$DATA_DIR"/incidents.json
  touch "$DATA_DIR/.service-desk"
fi
grep -q '^OUTAGE_STORE_PATH=' "$APP_DIR/.env" 2>/dev/null || echo "OUTAGE_STORE_PATH=$DATA_DIR/outages.json" >> "$APP_DIR/.env"
grep -q '^TICKET_STORE_PATH=' "$APP_DIR/.env" 2>/dev/null || echo "TICKET_STORE_PATH=$DATA_DIR/tickets.json" >> "$APP_DIR/.env"

rsync -a --delete --exclude node_modules --exclude dist --exclude .env --exclude .git "$REPO_DIR"/ "$APP_DIR"/
cd "$APP_DIR"
npm ci
npm run build
chown -R mcp:mcp "$APP_DIR" "$DATA_DIR"
systemctl restart cyber-incident-mcp
sleep 2
curl -fsS http://127.0.0.1:3000/health && echo " updated"
