import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import {
  addTicket,
  bestArticle,
  bestRoute,
  categorise,
  clean,
  findDuplicate,
  findStore,
  matchOutage,
  mentionsNotTrading,
  openTicketsForStore,
  outagesForStore,
  spoken,
  type Store,
} from "./store.js";

/**
 * Three tools, kept deliberately simple for the storm bMA:
 *   find_store  -> who is calling, plus any live outage at their store
 *   get_help    -> knowledge base answer, or which team to send them to
 *   log_ticket  -> raise the ticket; says whether to transfer now
 * Every input is a plain string. Every reply is flat JSON with a "speak" sentence.
 * Tools never throw: problems come back as { ok: false, speak, message }.
 */

function reply(payload: Record<string, unknown>): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(payload) }] };
}

function safe<A>(fn: (args: A) => Record<string, unknown>) {
  return async (args: A): Promise<CallToolResult> => {
    try {
      return reply(fn(args));
    } catch (e) {
      console.error("Tool error:", e);
      return reply({ ok: false, speak: "Sorry, I'm having trouble with that right now. Let me put you through to the team.", transfer_to_agent: true, message: (e as Error).message });
    }
  };
}

/** Turns "no", "false", "can't trade" and similar into false. Anything else (or nothing) is true. */
function yesNo(v: string | undefined): boolean | undefined {
  const t = (v ?? "").toLowerCase().trim();
  if (!t) return undefined;
  if (/^(n|no|false|0|not|cannot|can't|cant)\b/.test(t) || t.includes("not trading")) return false;
  return true;
}

function storeOrSaid(said: string): { store: Store | null; name: string; group: string | null; number: string | null } {
  const store = findStore(said);
  return store
    ? { store, name: store.store_name, group: store.franchise_group, number: store.store_number }
    : { store: null, name: said.trim().slice(0, 60), group: null, number: null };
}

export function registerTools(server: McpServer): void {
  server.registerTool(
    "find_store",
    {
      title: "Find the caller's store",
      description:
        "Call this first, as soon as the caller says which store they are calling from. Send the store name or store number exactly as they said it. Returns the store, its franchise group, any open tickets, and any live service outage affecting that store. If it finds an outage, read the outage message to the caller. Unknown stores are accepted, so carry on with the call either way.",
      inputSchema: {
        store: z.string().describe("Store name or number as the caller said it, e.g. Swindon Old Town or 28036"),
      },
    },
    safe(({ store }: { store: string }) => {
      const said = clean(store);
      if (!said) return { ok: false, speak: "Which store are you calling from?" };
      const s = storeOrSaid(said);
      const outages = outagesForStore({ franchise_group: s.group });
      const open = openTicketsForStore(s.name);
      const outageLine = outages.length
        ? ` Just so you know, ${outages.map((o) => o.message.replace(/^We're aware that /, "we're aware that ")).join(" Also, ")}`
        : "";
      return {
        ok: true,
        found: Boolean(s.store),
        store_name: s.name,
        store_number: s.number ?? "",
        franchise_group: s.group ?? "",
        open_tickets: open.map((t) => `${t.ticket_id}: ${t.summary}`).join("; "),
        live_outages: outages.map((o) => o.title).join("; "),
        speak: `Thanks, that's the ${s.name} store.${outageLine} What can I help you with today?`,
      };
    }),
  );

  server.registerTool(
    "get_help",
    {
      title: "Get help for a question",
      description:
        "Use for 'how do I' questions, basic technical problems, or anything that might belong to another team. Send the caller's question in their own words. Returns either knowledge base steps to read out (type 'knowledge'), the team that handles it (type 'redirect', with transfer true if you can put them through), or type 'none' if there is no answer, in which case offer to log a ticket.",
      inputSchema: {
        question: z.string().describe("The caller's question or problem in their own words"),
        store: z.string().optional().describe("Store name, if you have it"),
      },
    },
    safe(({ question, store }: { question: string; store?: string }) => {
      const q = clean(question);
      if (!q) return { ok: false, type: "none", speak: "Sorry, could you tell me a bit more about what's happening?" };
      const article = bestArticle(q);
      const route = bestRoute(q);
      // Another team's work wins only when it matches at least as strongly as an IT article.
      if (route && (!article || route.score >= article.score)) {
        const s = clean(store) ? storeOrSaid(store!) : null;
        const isFranchise = route.route.contact === "franchise_group";
        const contact = isFranchise ? (s?.group ? `the ${s.group} operations team` : "your franchise group's operations team") : route.route.contact;
        return {
          ok: true,
          type: "redirect",
          team: route.route.team,
          contact,
          transfer: route.route.transfer,
          speak: isFranchise
            ? `${route.route.speak} Please contact ${contact} directly. Is there anything IT related I can help with?`
            : route.route.speak,
        };
      }
      if (article) {
        return {
          ok: true,
          type: "knowledge",
          article_id: article.article.id,
          title: article.article.title,
          speak: `${article.article.steps} Did that sort it, or shall I log a ticket for you?`,
        };
      }
      return {
        ok: true,
        type: "none",
        speak: "I don't have a quick fix for that one, but I can log it for the team. Is the store still able to trade?",
      };
    }),
  );

  server.registerTool(
    "log_ticket",
    {
      title: "Log a Service Desk ticket",
      description:
        "Raise a ticket once you know the store and the issue. Always ask whether the store can still trade and send the answer in can_trade. Returns the ticket number to read out. If transfer_to_agent is true, the store can't trade: read the speak text, then transfer the call to a Service Desk agent straight away. If the issue matches a live outage, the ticket is linked to it automatically.",
      inputSchema: {
        store: z.string().describe("Store name or number"),
        issue: z.string().describe("One or two sentences: what is wrong and what they have tried"),
        can_trade: z.string().optional().describe("Can the store still trade and take orders? 'yes' or 'no'"),
        caller_name: z.string().optional().describe("Caller's first name, if given"),
        call_id: z.string().optional().describe("Leave out unless you were given a call ID"),
      },
    },
    safe(({ store, issue, can_trade, caller_name, call_id }: { store: string; issue: string; can_trade?: string; caller_name?: string; call_id?: string }) => {
      const said = clean(store);
      const text = clean(issue);
      if (!said || !text) {
        return { ok: false, speak: said ? "Could you tell me what the problem is?" : "Which store are you calling from?" };
      }
      const s = storeOrSaid(said);
      const summary = text.length > 90 ? text.slice(0, 87).replace(/\s+\S*$/, "") + "..." : text;
      const callId = clean(call_id);
      const dup = findDuplicate(callId, s.name, summary);
      if (dup) {
        return {
          ok: true,
          duplicate: true,
          ticket_number: String(dup.ticket_id),
          priority: dup.priority,
          transfer_to_agent: dup.transfer,
          speak: `I've already logged that one. Your ticket number is ${spoken(dup.ticket_id)}.`,
        };
      }
      const trading = yesNo(can_trade) === false || mentionsNotTrading(text) ? false : true;
      const outage = matchOutage({ franchise_group: s.group }, text);
      const { category, team } = categorise(text);
      const priority = !trading ? "P1" : outage ? "P2" : "P3";
      const ticket = addTicket({
        call_id: callId ?? `VA-${Date.now().toString(36).toUpperCase()}`,
        store_number: s.number,
        store_name: s.name,
        franchise_group: s.group,
        caller_name: clean(caller_name) ?? null,
        summary,
        details: text.slice(0, 1500),
        category,
        priority,
        can_trade: trading,
        team,
        outage_id: outage?.id ?? null,
        transfer: !trading,
      });
      const ref = spoken(ticket.ticket_id);
      let speak: string;
      if (!trading) {
        speak = `As the store can't trade, I've logged this as urgent, ticket ${ref}, and I'm putting you through to a Service Desk agent now.`;
      } else if (outage) {
        speak = `This is part of a known issue, so I've added your store to it. Your ticket number is ${ref}. ${outage.workaround} ${outage.eta} Is there anything else I can help with?`;
      } else {
        speak = `I've logged that for the ${team} with ticket number ${ref}. They'll pick it up and contact the store. Is there anything else I can help with?`;
      }
      return {
        ok: true,
        ticket_number: String(ticket.ticket_id),
        priority,
        category,
        team,
        linked_outage: outage?.title ?? "",
        transfer_to_agent: !trading,
        speak,
      };
    }),
  );
}
