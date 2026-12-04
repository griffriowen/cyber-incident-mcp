#!/usr/bin/env bash
# Put tickets and outages back to the starting demo data (run before a demo).
# The "Reset demo" button on the board does the same thing.
#   sudo ./deploy/reset-demo-data.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
rm -f /var/lib/cyber-incident-mcp/tickets.json /var/lib/cyber-incident-mcp/outages.json
systemctl restart cyber-incident-mcp
echo "Demo data reset."
