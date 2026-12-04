import path from "node:path";
import express, { type NextFunction, type Request, type Response, type Router } from "express";
import { listOutages, listTickets, resetDemo, setOutageActive, setTicketStatus, storeVersion, type Status } from "./store.js";

/**
 * The Service Desk board shown on screen during the demo: live tickets, outage switches and a reset.
 * If BOARD_PASSWORD is set the browser asks for it (any username); otherwise the board is open.
 */
export function boardRouter(): Router {
  const r = express.Router();
  const password = process.env.BOARD_PASSWORD ?? "";

  r.use((req: Request, res: Response, next: NextFunction) => {
    if (!password) return next();
    const [, b64] = (req.header("authorization") ?? "").split(" ");
    const given = b64 ? Buffer.from(b64, "base64").toString().split(":").slice(1).join(":") : "";
    if (given === password) return next();
    res.set("WWW-Authenticate", 'Basic realm="Service Desk board"').status(401).send("Password required.");
  });

  r.get("/api/state", (_req, res) => {
    res.json({ version: storeVersion(), tickets: listTickets(), outages: listOutages() });
  });

  r.post("/api/outage/:id", (req, res) => {
    const o = setOutageActive(req.params.id, Boolean(req.body?.active));
    o ? res.json(o) : res.status(404).json({ error: "No such outage." });
  });

  r.post("/api/ticket/:id", (req, res) => {
    const status = req.body?.status as Status;
    if (!["New", "In progress", "Resolved"].includes(status)) {
      res.status(400).json({ error: "Status must be New, In progress or Resolved." });
      return;
    }
    const t = setTicketStatus(Number(req.params.id), status);
    t ? res.json(t) : res.status(404).json({ error: "No such ticket." });
  });

  r.post("/api/reset", (_req, res) => {
    resetDemo();
    res.json({ reset: true });
  });

  r.use(express.static(path.resolve(process.cwd(), "public/board"), { index: "index.html" }));
  return r;
}
