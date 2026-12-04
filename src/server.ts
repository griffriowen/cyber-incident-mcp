import "dotenv/config";
import express, { type NextFunction, type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { registerTools } from "./tools.js";
import { boardRouter } from "./board.js";
import { getTicketByCallId, stores } from "./store.js";

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST ?? "0.0.0.0";
const API_KEY = process.env.MCP_API_KEY;

if (!API_KEY || API_KEY === "change-me") {
  console.error("MCP_API_KEY is not set. Copy .env.example to .env and set a real token.");
  process.exit(1);
}

/** Accepts the key as "Authorization: Bearer <key>" or in the URL as /mcp/<key>. */
function auth(req: Request, res: Response, next: NextFunction): void {
  const header = req.header("authorization") ?? "";
  const pathKey = typeof req.params?.key === "string" ? req.params.key : "";
  if (header !== `Bearer ${API_KEY}` && pathKey !== API_KEY) {
    res.status(401).json({ error: "Invalid or missing key." });
    return;
  }
  next();
}

const app = express();
app.set("trust proxy", "loopback");
app.use(express.json({ limit: "100kb" }));

// One line per request, key hidden, so the server log shows exactly what the bMA sent.
app.use((req, res, next) => {
  const started = Date.now();
  const safePath = req.path.replace(/^\/(mcp|api\/ticket\/by-call)\/.+/, "/$1/<key>");
  const rpc = req.body && typeof req.body === "object" ? req.body : null;
  const detail =
    rpc?.method === "tools/call"
      ? ` ${rpc.params?.name} ${JSON.stringify(rpc.params?.arguments ?? {}).slice(0, 300)}`
      : rpc?.method
        ? ` ${rpc.method}`
        : "";
  res.on("finish", () => console.log(`${req.method} ${safePath} -> ${res.statusCode} (${Date.now() - started}ms)${detail}`));
  next();
});

app.use("/board", boardRouter());
app.get("/", (_req, res) => res.redirect(302, "/board"));
app.get("/health", (_req, res) => res.json({ status: "ok", stores: stores.length }));

// MCP endpoint for the bMA. Stateless: a fresh server per request, nothing to get out of sync.
app.post(["/mcp", "/mcp/:key"], auth, async (req, res) => {
  const server = new McpServer({ name: "service-desk-mcp", version: "1.0.0" });
  registerTools(server);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => {
    void transport.close();
    void server.close();
  });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error("MCP request failed:", err);
    if (!res.headersSent) res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal server error" }, id: null });
  }
});

const notAllowed = (_req: Request, res: Response) =>
  res.status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "Use POST. This server is stateless." }, id: null });
app.get(["/mcp", "/mcp/:key"], notAllowed);
app.delete(["/mcp", "/mcp/:key"], notAllowed);

// Optional, for storm FLOW: the ticket raised on this call, as flat fields for the agent screen pop.
app.post(["/api/ticket/by-call", "/api/ticket/by-call/:key"], auth, (req, res) => {
  const callId = typeof req.body?.call_id === "string" ? req.body.call_id.trim() : "";
  const t = callId ? getTicketByCallId(callId) : null;
  res.json({
    found: Boolean(t),
    ticket_number: t ? String(t.ticket_id) : "",
    store_name: t?.store_name ?? "",
    caller_name: t?.caller_name ?? "",
    priority: t?.priority ?? "",
    category: t?.category ?? "",
    summary: t?.summary ?? "",
    linked_outage: t?.outage_id ?? "",
    agent_assist_text: t
      ? `${t.priority} ${t.category} ticket ${t.ticket_id} for ${t.store_name}${t.caller_name ? ` (${t.caller_name})` : ""}. ${t.can_trade ? "Store can trade." : "STORE CANNOT TRADE."} ${t.details}`.slice(0, 1000)
      : "The virtual agent did not log a ticket on this call.",
  });
});

app.listen(PORT, HOST, () => console.log(`service-desk-mcp on http://${HOST}:${PORT} (MCP at /mcp, board at /board)`));
