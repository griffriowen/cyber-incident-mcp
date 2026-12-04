# Deploying on the VPS

The scripts in `deploy/` do everything. The server runs Node behind Caddy, which provides HTTPS automatically.

## First time on a fresh server

1. Point the domain's DNS **A record** (for example `servicedesk.griffriowen.co.uk`) at the VPS IP address.
2. On the VPS:

```bash
git clone https://github.com/griffriowen/cyber-incident-mcp.git ~/cyber-incident-mcp
cd ~/cyber-incident-mcp
sudo ./deploy/setup-vps.sh servicedesk.griffriowen.co.uk "$(openssl rand -hex 32)"
```

Note the key it prints in the "bMA MCP URL" line. That address goes into the storm bMA.

Warning: `setup-vps.sh` replaces `/etc/caddy/Caddyfile`. If the VPS already serves other sites through Caddy, add this site to the existing Caddyfile by hand instead.

## Updating a server that already runs this (including the old Ironwatch install)

```bash
cd ~/cyber-incident-mcp
git pull
sudo ./deploy/update-vps.sh
```

The first update after the switch from Ironwatch clears the old cyber tickets. The API key in `/opt/cyber-incident-mcp/.env` stays the same, so the bMA address does not change.

## Before each demo

Press **Reset demo** on the board, or run `sudo ./deploy/reset-demo-data.sh`.

## Logs

```bash
sudo journalctl -u cyber-incident-mcp -f
```

Every tool call the bMA makes shows here with the details it sent. This is the first place to look if the bMA misbehaves.

The install folders are still called `cyber-incident-mcp` so that existing servers update in place.
