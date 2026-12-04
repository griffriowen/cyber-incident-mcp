import fs from "node:fs";
import path from "node:path";

/**
 * All demo data lives here: stores, knowledge base, routing directory, outages and tickets.
 * Seed files sit in data/. Tickets and outage changes are written to the runtime files
 * (TICKET_STORE_PATH, OUTAGE_STORE_PATH) so a restart keeps them and a reset clears them.
 */

export interface Store {
  store_number: string;
  store_name: string;
  town: string;
  county: string | null;
  nation: string;
  franchise_group: string;
}

export interface Article {
  id: string;
  title: string;
  keywords: string[];
  steps: string;
}

export interface Route {
  id: string;
  team: string;
  handles: string;
  keywords: string[];
  contact: string;
  transfer: boolean;
  speak: string;
}

export interface Outage {
  id: string;
  title: string;
  systems: string[];
  scope: string[];
  scope_label: string;
  active: boolean;
  message: string;
  workaround: string;
  eta: string;
  affected_stores: Array<{ store_name: string; ticket_id: number; at: string }>;
}

export type Priority = "P1" | "P2" | "P3" | "P4";
export type Status = "New" | "In progress" | "Resolved";

export interface Ticket {
  ticket_id: number;
  call_id: string;
  created_at: string;
  updated_at: string;
  store_number: string | null;
  store_name: string;
  franchise_group: string | null;
  caller_name: string | null;
  summary: string;
  details: string;
  category: string;
  priority: Priority;
  can_trade: boolean;
  team: string;
  status: Status;
  source: string;
  outage_id: string | null;
  transfer: boolean;
}

const DATA = path.resolve(process.cwd(), "data");
const RUNTIME = path.resolve(process.cwd(), "data/runtime");
const TICKET_FILE = path.resolve(process.env.TICKET_STORE_PATH ?? path.join(RUNTIME, "tickets.json"));
const OUTAGE_FILE = path.resolve(process.env.OUTAGE_STORE_PATH ?? path.join(RUNTIME, "outages.json"));

function read<T>(file: string, fallback: T): T {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as T;
  } catch {
    return fallback;
  }
}

function write(file: string, value: unknown): void {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(value, null, 2));
  } catch (err) {
    // Best effort for a demo store: the in-memory copy still works.
    console.error(`Could not save ${file}:`, (err as Error).message);
  }
}

export const stores: Store[] = read(path.join(DATA, "stores.json"), []);
export const articles: Article[] = read(path.join(DATA, "knowledge_base.json"), []);
export const routes: Route[] = read(path.join(DATA, "directory.json"), []);
const seedOutages: Outage[] = read(path.join(DATA, "outages.json"), []);
const seedTickets: Ticket[] = read(path.join(DATA, "tickets.seed.json"), []);

let outages: Outage[] = read(OUTAGE_FILE, seedOutages);
let tickets: Ticket[] = read(TICKET_FILE, seedTickets);
let version = 1;

function saved(): void {
  version += 1;
  write(TICKET_FILE, tickets);
  write(OUTAGE_FILE, outages);
}

export const storeVersion = (): number => version;
export const listTickets = (): Ticket[] => [...tickets].sort((a, b) => b.created_at.localeCompare(a.created_at));
export const listOutages = (): Outage[] => outages;

/** Puts tickets and outages back to the starting demo data. */
export function resetDemo(): void {
  tickets = structuredClone(seedTickets);
  outages = structuredClone(seedOutages);
  saved();
}

// ---------- Text matching ----------

/** Lower case, "&" to "and", punctuation and apostrophes removed, single spaces. */
export function norm(s: string | null | undefined): string {
  return ` ${(s ?? "")
    .toLowerCase()
    .replace(/&/g, " and ")
    .replace(/['’]/g, "")
    .replace(/[^a-z0-9]+/g, " ")
    .trim()} `;
}

/** True if the phrase appears in the text as whole words. */
function has(text: string, phrase: string): boolean {
  return norm(text).includes(norm(phrase));
}

/** Blank, or an unfilled template placeholder such as {call_id}, counts as missing. */
export function clean(v: unknown): string | undefined {
  const t = typeof v === "string" ? v.trim() : typeof v === "number" ? String(v) : "";
  return !t || /[{}]/.test(t) ? undefined : t;
}

// ---------- Stores ----------

/**
 * Finds a store by number or by name. The longest store name contained in what the caller said
 * wins, so "Swindon Old Town" beats "Swindon". Returns null if nothing matches.
 */
export function findStore(said: string): Store | null {
  const digits = said.replace(/\D/g, "");
  if (digits.length >= 4) {
    const byNumber = stores.find((s) => s.store_number === digits);
    if (byNumber) return byNumber;
  }
  const text = norm(said.replace(/\bdomino'?s\b/gi, "").replace(/\bstore\b/gi, ""));
  if (text.trim() === "") return null;
  const exact = stores.find((s) => norm(s.store_name) === text);
  if (exact) return exact;
  const contained = stores
    .filter((s) => text.includes(norm(s.store_name)))
    .sort((a, b) => b.store_name.length - a.store_name.length);
  if (contained.length) return contained[0];
  // "Leamington" for "Royal Leamington Spa", "Hull" for "Kingston upon Hull".
  const partial = stores.find((s) => norm(s.store_name).includes(text) && text.trim().length >= 4);
  if (partial) return partial;
  if (has(said, "hull")) return stores.find((s) => s.store_name === "Kingston upon Hull") ?? null;
  return null;
}

export function outagesForStore(store: { franchise_group: string | null }): Outage[] {
  return outages.filter(
    (o) => o.active && (o.scope.includes("all") || (store.franchise_group !== null && o.scope.includes(store.franchise_group))),
  );
}

/** An active outage for this store whose systems match the issue described, if any. */
export function matchOutage(store: { franchise_group: string | null }, issue: string): Outage | null {
  return outagesForStore(store).find((o) => o.systems.some((k) => has(issue, k))) ?? null;
}

export function openTicketsForStore(storeName: string): Ticket[] {
  return tickets.filter((t) => t.store_name === storeName && t.status !== "Resolved");
}

// ---------- Knowledge base and routing ----------

function score(question: string, keywords: string[]): number {
  return keywords.reduce((sum, k) => sum + (has(question, k) ? k.split(" ").length + 1 : 0), 0);
}

export function bestArticle(question: string): { article: Article; score: number } | null {
  const ranked = articles.map((a) => ({ article: a, score: score(question, a.keywords) })).sort((a, b) => b.score - a.score);
  return ranked[0]?.score ? ranked[0] : null;
}

export function bestRoute(question: string): { route: Route; score: number } | null {
  const ranked = routes.map((r) => ({ route: r, score: score(question, r.keywords) })).sort((a, b) => b.score - a.score);
  return ranked[0]?.score ? ranked[0] : null;
}

// ---------- Tickets ----------

const CATEGORIES: Array<[string, string, string[]]> = [
  ["Payments", "Payments team", ["card", "payment", "pdq", "contactless", "chip and pin", "declined"]],
  ["Online ordering", "Digital support", ["online", "app order", "web order", "website", "orders not coming", "orders not showing"]],
  ["Tills", "Service Desk", ["till", "tills", "pos", "epos", "register"]],
  ["Kitchen screens", "Service Desk", ["kitchen screen", "kitchen display", "makeline", "make line", "kds"]],
  ["Printers", "Service Desk", ["printer", "printers", "receipt", "label", "labels"]],
  ["Network", "Network team", ["internet", "wifi", "wi fi", "network", "router", "broadband", "connection"]],
  ["Accounts and passwords", "Service Desk", ["password", "locked", "login", "log in", "sign in", "account"]],
  ["Telephony", "Network team", ["phone", "telephone", "dial tone"]],
  ["Hardware", "Service Desk", ["pc", "computer", "laptop", "screen", "tablet", "cctv", "camera", "clock"]],
];

export function categorise(issue: string): { category: string; team: string } {
  for (const [category, team, words] of CATEGORIES) {
    if (words.some((w) => has(issue, w))) return { category, team };
  }
  return { category: "General", team: "Service Desk" };
}

/** Phrases that mean the store cannot trade, even if the agent did not say so. */
const NOT_TRADING = [
  "cant trade", "cannot trade", "not trading", "cant take orders", "cannot take orders", "no orders at all",
  "store is closed", "had to close", "all tills down", "every till", "all the tills", "no tills",
  "cant take payments", "cannot take payments", "cant take any payments", "completely down",
];

export function mentionsNotTrading(issue: string): boolean {
  return NOT_TRADING.some((p) => has(issue, p));
}

function nextTicketId(): number {
  return tickets.reduce((max, t) => Math.max(max, t.ticket_id), 104230) + 1;
}

/** A ticket for the same call, or for the same store and issue in the last three minutes. */
export function findDuplicate(callId: string | undefined, storeName: string, summary: string): Ticket | null {
  const cutoff = Date.now() - 3 * 60 * 1000;
  return (
    tickets.find((t) => callId && t.call_id === callId) ??
    tickets.find((t) => t.store_name === storeName && t.summary === summary && Date.parse(t.created_at) > cutoff) ??
    null
  );
}

export function addTicket(t: Omit<Ticket, "ticket_id" | "created_at" | "updated_at" | "status" | "source">): Ticket {
  const now = new Date().toISOString();
  const ticket: Ticket = { ...t, ticket_id: nextTicketId(), created_at: now, updated_at: now, status: "New", source: "Phone (virtual agent)" };
  tickets.push(ticket);
  if (ticket.outage_id) {
    const o = outages.find((x) => x.id === ticket.outage_id);
    if (o && !o.affected_stores.some((s) => s.store_name === ticket.store_name)) {
      o.affected_stores.push({ store_name: ticket.store_name, ticket_id: ticket.ticket_id, at: now });
    }
  }
  saved();
  return ticket;
}

export function getTicketByCallId(callId: string): Ticket | null {
  return tickets.find((t) => t.call_id === callId) ?? null;
}

export function setTicketStatus(id: number, status: Status): Ticket | null {
  const t = tickets.find((x) => x.ticket_id === id);
  if (!t) return null;
  t.status = status;
  t.updated_at = new Date().toISOString();
  saved();
  return t;
}

export function setOutageActive(id: string, active: boolean): Outage | null {
  const o = outages.find((x) => x.id === id);
  if (!o) return null;
  o.active = active;
  saved();
  return o;
}

/** Reads a ticket number digit by digit so text to speech says it clearly. */
export function spoken(id: number): string {
  return String(id).split("").join(" ");
}
