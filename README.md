# Store Service Desk MCP server (Domino's demo)

Demo backend for a storm bMA voice agent answering a store Service Desk line. The bMA calls three tools during the call. A live board shows tickets appearing, with switches to start and end service outages.

Everything here is demo data. Tickets are stored on this server, shaped like service desk tickets, and are **not** sent to Halo. A real Halo integration would come at POC stage.

## The three tools

| Tool | When the bMA calls it | What it returns |
|---|---|---|
| `find_store` | As soon as the caller names their store | The store, franchise group, open tickets, and any **live outage** at that store (read out to the caller) |
| `get_help` | "How do I" questions, simple faults, or anything that may belong to another team | `knowledge`: steps to read out. `redirect`: the team that handles it, and whether to transfer. `none`: offer a ticket |
| `log_ticket` | Once the store and issue are known. Always ask "can the store still trade?" | Ticket number (spelt out for speech). `transfer_to_agent: true` if the store can't trade. Links to a live outage automatically |

Every input is a plain string. Every reply has a `speak` field: a ready-made sentence for the bMA to say.

### How the tickets are prioritised

- **P1**, transfer now: the store can't trade (`can_trade: "no"`, or the issue says something like "all tills down" or "can't take orders").
- **P2**: matches a live outage at that store. The store is added to the outage on the board.
- **P3**: everything else.

If the bMA calls `log_ticket` twice for the same thing within three minutes, the second call returns the first ticket instead of creating a duplicate.

## Demo data (`data/`)

- `stores.json`: 208 stores, one for each UK town and city over 50,000 people (ONS 2021 built-up areas for England and Wales, NRS 2020 settlements for Scotland, NISRA 2021 for Northern Ireland), plus Swindon Old Town. Store numbers and franchise groups are **made up** for the demo. Any store name not on the list is still accepted.
- `knowledge_base.json`: 15 sample IT articles (tills, card terminals, printers, kitchen screens, Wi-Fi, passwords and so on).
- `directory.json`: 7 teams outside the Service Desk (Facilities, franchise group, People, Supply Chain, Marketing, Customer Care, Health and Safety). Phone numbers are Ofcom drama numbers.
- `outages.json`: card payments failing (on at the start, South West, South East and London) and online orders delayed (off, all stores).
- `tickets.seed.json`: one existing ticket for Bracknell.

To use Domino's real data later, replace these files with theirs in the same format.

## Demo scenarios

1. **Store can't trade:** "Swindon Old Town, all our tills are frozen and we can't take orders." P1, transferred.
2. **Ticket logged:** "Leeds, the receipt printer is jammed." P3, ticket number read back.
3. **How do I:** "How do I reset the kitchen screen?" Steps read out.
4. **Wrong team:** "Our oven isn't heating up." Sent to Facilities. "Can we change our opening hours?" Sent to the franchise group.
5. **Outage:** call from Bristol, card machine declining. Linked to the card outage. Or press **Start outage** on online orders, then call from any store.

## Addresses

| Path | For |
|---|---|
| `POST /mcp/<MCP_API_KEY>` | The bMA. (Or `POST /mcp` with `Authorization: Bearer <key>`.) |
| `/board` | The board to show on screen. Asks for a password only if `BOARD_PASSWORD` is set. |
| `POST /api/ticket/by-call/<key>` | Optional, for storm FLOW. Body `{ "call_id": "..." }`. Returns the call's ticket as flat fields for the agent screen pop. |
| `GET /health` | Quick check that the server is up. |

## Run it locally

```bash
npm install
cp .env.example .env      # set MCP_API_KEY
npm run dev
npm test                  # second terminal: runs every scenario over MCP
```

To test the live server: `MCP_URL=https://<domain>/mcp/<key> npm test`

Hosting is covered in `DEPLOY-VPS.md`. The voice agent instructions to paste into the storm bMA are in `docs/bma-instructions.md`.
