import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import {
  CALLER_ADVICE,
  createTicket,
  findCustomerById,
  findCustomerByName,
  findCustomerByPhone,
  getCallLogsForCustomer,
  getTicketByCallId,
  getTicketsByName,
  getTicketsForCustomer,
  nameMatches,
  normalisePhone,
  organisationMatches,
  getTicketByRef,
  getTicketsByPhone,
  matchKnownIncidents,
  detectOutbreak,
  saveCallLog,
  updateTicket,
  getCallLog,
  spokenRef,
} from "../store/ticketStore.js";
import type { Customer, ToolError } from "../types/incident.types.js";

const CATEGORIES = [
  "ransomware",
  "phishing",
  "account_compromise",
  "malware",
  "data_breach",
  "ddos",
  "lost_device",
  "other",
] as const;

const SEVERITIES = ["P1", "P2", "P3", "P4"] as const;

/**
 * The MCP only ever receives what Aggie captures on the call; it cannot read storm.
 * Treat blanks and unfilled template placeholders such as "{call_id}" as missing.
 */
function clean(v: string | undefined | null): string | undefined {
  const t = typeof v === "string" ? v.trim() : "";
  return !t || /[{}]/.test(t) ? undefined : t;
}

/** Our own call reference, used when no call ID is supplied. */
function newCallId(): string {
  return "AGG-" + Date.now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 5).toUpperCase();
}

function ok(payload: Record<string, unknown>): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(payload) }] };
}

function fail(code: string, message: string): CallToolResult {
  const err: ToolError = { error: true, code, message };
  return { isError: true, content: [{ type: "text", text: JSON.stringify(err) }] };
}

/** Wraps a handler so it never throws; every failure becomes a structured error. */
function safe<A>(fn: (args: A) => CallToolResult) {
  return async (args: A): Promise<CallToolResult> => {
    try {
      return fn(args);
    } catch (e) {
      return fail("internal_error", (e as Error).message);
    }
  };
}

function verifiedPayload(customer: Customer, verification: "Verified" | "Unverified", guidance?: string): Record<string, unknown> {
  const open = getTicketsForCustomer(customer).filter((t) => t.status !== "resolved" && t.status !== "closed");
  const first = customer.name.split(" ")[0];
  return {
    found: true,
    verified: verification === "Verified",
    verification,
    customer,
    open_ticket_refs: open.map((t) => t.ticket_ref),
    // Earlier calls logged with log_call. Only use these once the caller is verified.
    recent_calls: getCallLogsForCustomer(customer).map((c) => ({ logged_at: c.logged_at, call_reason: c.call_reason, ticket_ref: c.ticket_ref, summary: c.summary })),
    speak: verification !== "Verified"
      ? ""
      : open.length
        ? `Thanks ${first}. I can see you already have ${open.length} open ticket${open.length > 1 ? "s" : ""} with us. Is this about ${open.length > 1 ? "one of those" : "that"}, or something new?`
        : `Thanks ${first}. Can you tell me briefly what's happened?`,
    ...(guidance ? { guidance } : {}),
  };
}

export function registerTools(server: McpServer): void {
  server.registerTool(
    "identify_caller",
    {
      title: "Identify caller",
      description:
        "Check who is calling. Send the caller_name and organisation the caller gave you; add caller_phone if you have it. Returns verification (Verified, Unverified or Failed) and, only when Verified, the customer record, open tickets and earlier calls.",
      inputSchema: {
        caller_name: z.string().optional().describe("Name exactly as the caller said it, e.g. James or James Okafor"),
        organisation: z.string().optional().describe("Organisation exactly as the caller said it, e.g. Harrow Valley"),
        caller_phone: z.string().optional().describe("Caller's phone number, if known, e.g. +447700900101"),
        customer_id: z.string().optional().describe("Customer ID from CKS, if known"),
      },
    },
    safe(({ caller_name, organisation, caller_phone, customer_id }: { caller_name?: string; organisation?: string; caller_phone?: string; customer_id?: string }) => {
      caller_phone = clean(caller_phone);
      const phone = normalisePhone(caller_phone) ? caller_phone : undefined;
      if (!caller_name && !organisation && !phone && !customer_id) {
        return fail("missing_input", "Provide caller_name and organisation (and caller_phone if you have it).");
      }
      const said = Boolean(caller_name || organisation);
      const byRecord = findCustomerById(customer_id) ?? findCustomerByPhone(phone);
      const verifiedRecord = (c: Customer | null) => c && nameMatches(caller_name, c.name) && organisationMatches(organisation, c.organisation);

      // Phone only, no name given yet: the original behaviour, for callers that look up before asking.
      if (byRecord && !said) {
        return ok(verifiedPayload(byRecord, "Unverified", "Record found for this number. Ask for their name and organisation and call identify_caller again with them before sharing anything."));
      }

      // The number belongs to a customer but the caller gave different details: do not reveal anything.
      if (byRecord && !verifiedRecord(byRecord)) {
        return ok({
          found: true,
          verified: false,
          verification: "Failed",
          speak: "Sorry, I can't match those details. Could you confirm your full name and the organisation you're calling from?",
          guidance: "Ask once more for name and organisation. If they still do not match, treat the caller as Failed verification.",
        });
      }

      const customer = byRecord ?? findCustomerByName(caller_name, organisation);
      if (customer) return ok(verifiedPayload(customer, "Verified"));

      return ok({
        found: false,
        verified: false,
        verification: "Unverified",
        speak: "Thanks, I'll take some details and get this logged straight away.",
        guidance: "No customer record matches. Treat as a new, Unverified caller: they can report an incident but must not be told about existing tickets.",
      });
    }),
  );

  server.registerTool(
    "check_known_incidents",
    {
      title: "Check known incidents",
      description:
        "Check whether the caller's issue matches an incident the security team is already handling. Call this BEFORE create_ticket once you know roughly what has happened, so you can reassure the caller and link their ticket.",
      inputSchema: {
        category: z.enum(CATEGORIES).optional(),
        affected_system: z.string().optional().describe("e.g. email, VPN, laptop, finance system"),
        description: z.string().optional().describe("Short summary of what the caller reported"),
      },
    },
    safe((args: { category?: (typeof CATEGORIES)[number]; affected_system?: string; description?: string }) => {
      const matches = matchKnownIncidents(args);
      if (!matches.length) {
        return ok({ match: false, speak: "" });
      }
      const top = matches[0];
      return ok({
        match: true,
        incident_ref: top.incident_ref,
        title: top.title,
        status: top.status,
        other_matches: matches.slice(1).map((m) => m.incident_ref),
        speak: top.caller_guidance,
      });
    }),
  );

  server.registerTool(
    "create_ticket",
    {
      title: "Create security incident ticket",
      description:
        "Raise a security incident ticket once you have the caller's name, what happened, the affected system and the category. Returns the ticket reference, severity, assigned team and immediate advice to read to the caller.",
      inputSchema: {
        caller_name: z.string(),
        caller_phone: z.string().optional(),
        customer_id: z.string().optional(),
        call_id: z.string().optional().describe("Optional. Leave out unless you were given a call ID; the server makes its own"),
        organisation: z.string().optional(),
        category: z.enum(CATEGORIES),
        affected_system: z.string(),
        description: z.string().describe("Two or three sentences describing what happened"),
        time_detected: z.string().optional().describe("When the caller noticed, in any format"),
        containment_actions_taken: z.array(z.string()).optional(),
        severity: z.enum(SEVERITIES).optional().describe("Leave blank to let the system decide"),
        linked_incident_ref: z.string().optional().describe("From check_known_incidents, if matched"),
      },
    },
    safe((args: {
      caller_name: string;
      caller_phone?: string;
      customer_id?: string;
      call_id?: string;
      organisation?: string;
      category: (typeof CATEGORIES)[number];
      affected_system: string;
      description: string;
      time_detected?: string;
      containment_actions_taken?: string[];
      severity?: (typeof SEVERITIES)[number];
      linked_incident_ref?: string;
    }) => {
      args.call_id = clean(args.call_id);
      args.caller_phone = clean(args.caller_phone);
      if (args.call_id) {
        const existing = getTicketByCallId(args.call_id);
        if (existing) {
          return ok({
            duplicate: true,
            ticket: existing,
            ticket_ref_spoken: spokenRef(existing.ticket_ref),
            speak: `I have already raised a ticket for this call. Your reference is ${spokenRef(existing.ticket_ref)}.`,
          });
        }
      }
      const customer = findCustomerById(args.customer_id) ?? findCustomerByPhone(args.caller_phone) ?? findCustomerByName(args.caller_name, args.organisation);
      const ticket = createTicket(
        {
          call_id: args.call_id ?? newCallId(),
          customer_id: customer?.customer_id ?? args.customer_id ?? null,
          caller_name: args.caller_name,
          caller_phone: args.caller_phone ?? customer?.phone ?? null,
          organisation: args.organisation ?? customer?.organisation ?? null,
          category: args.category,
          affected_system: args.affected_system,
          description: args.description,
          time_detected: args.time_detected ?? null,
          containment_actions_taken: args.containment_actions_taken ?? [],
          linked_incident_ref: args.linked_incident_ref ?? null,
          severity: args.severity ?? null,
        },
        customer?.tier ?? null,
      );
      const urgent = ticket.severity === "P1";
      // Repeated similar reports become a known incident automatically.
      const outbreak = detectOutbreak(ticket);
      const outbreakLine = !outbreak
        ? ""
        : outbreak.created
          ? `We've now had ${outbreak.reports} similar reports, so I've flagged this to the security team as a wider incident and they're looking at it together. `
          : `This matches an issue we're already investigating, so your report has been added to it. `;
      return ok({
        ticket,
        ticket_ref_spoken: spokenRef(ticket.ticket_ref),
        advice_for_caller: CALLER_ADVICE[ticket.category],
        transfer_to_agent: urgent,
        known_incident: outbreak
          ? { incident_ref: outbreak.incident.incident_ref, title: outbreak.incident.title, newly_detected: outbreak.created, reports: outbreak.reports }
          : null,
        speak:
          `I have raised ticket ${spokenRef(ticket.ticket_ref)} at priority ${ticket.severity[1]}, assigned to ${ticket.assigned_team}. ` +
          outbreakLine +
          `${CALLER_ADVICE[ticket.category]} ` +
          (urgent
            ? "Because this is critical, I am putting you through to a security analyst now."
            : "Is there anything else you can tell me that would help the team?"),
      });
    }),
  );

  server.registerTool(
    "log_call",
    {
      title: "Log the call",
      description:
        "Save the outcome of this call. Call this ONCE, just before every handover, on every call, including failed verification and status checks. Include ticket_ref when this call raised or discussed a ticket, so the call shows on that ticket.",
      inputSchema: {
        call_id: z.string().optional().describe("Optional. Leave out unless you were given a call ID"),
        caller_phone: z.string().optional(),
        caller_name: z.string().optional(),
        organisation: z.string().optional(),
        verification_status: z.enum(["Verified", "Unverified", "Failed"]),
        call_reason: z.enum(["new_incident", "existing_ticket", "failed_verification", "other"]),
        ticket_ref: z.string().optional().describe("Only a reference returned by create_ticket or get_ticket_status"),
        advice_given: z.string().optional(),
        transfer_priority: z.enum(["Urgent", "Standard"]),
        summary: z.string().describe("Up to five sentences, facts only"),
        notes: z.string().optional().describe("Anything the handler must know: distress, press, suspicious behaviour, tool failures"),
      },
    },
    safe((args: {
      call_id?: string;
      caller_phone?: string;
      caller_name?: string;
      organisation?: string;
      verification_status: "Verified" | "Unverified" | "Failed";
      call_reason: "new_incident" | "existing_ticket" | "failed_verification" | "other";
      ticket_ref?: string;
      advice_given?: string;
      transfer_priority: "Urgent" | "Standard";
      summary: string;
      notes?: string;
    }) => {
      const givenId = clean(args.call_id);
      let ticketRef = clean(args.ticket_ref) ?? (givenId ? getTicketByCallId(givenId)?.ticket_ref : undefined) ?? null;
      const ticket = ticketRef ? getTicketByRef(ticketRef) : null;
      if (ticketRef && !ticket) {
        return fail("unknown_ticket_ref", `${ticketRef} does not exist. Only use a reference returned by create_ticket or get_ticket_status.`);
      }
      if (ticket) ticketRef = ticket.ticket_ref;
      // No call ID from storm: reuse the ID create_ticket made for this ticket if this call
      // has not been logged yet (the call that raised it); otherwise make a fresh one, so a
      // caller ringing back never overwrites the original call's log.
      const callId = givenId ?? (ticket?.call_id && !getCallLog(ticket.call_id) ? ticket.call_id : newCallId());
      const log = saveCallLog({
        call_id: callId,
        caller_phone: clean(args.caller_phone) ?? null,
        caller_name: args.caller_name ?? null,
        organisation: args.organisation ?? null,
        verification_status: args.verification_status,
        call_reason: args.call_reason,
        ticket_ref: ticketRef,
        advice_given: args.advice_given ?? null,
        transfer_priority: args.transfer_priority,
        summary: args.summary.slice(0, 1500),
        notes: args.notes ?? null,
      });
      return ok({ logged: true, call_id: log.call_id, ticket_ref: log.ticket_ref, speak: "" });
    }),
  );

  server.registerTool(
    "get_ticket_status",
    {
      title: "Get ticket status",
      description:
        "Look up an existing ticket by reference, or the caller's most recent tickets by phone number. Use when the caller is ringing back about something already reported.",
      inputSchema: {
        ticket_ref: z.string().optional().describe("e.g. SEC-240981, or digits only"),
        caller_name: z.string().optional().describe("The verified caller's name, if there is no reference"),
        organisation: z.string().optional(),
        caller_phone: z.string().optional(),
      },
    },
    safe(({ ticket_ref, caller_name, organisation, caller_phone }: { ticket_ref?: string; caller_name?: string; organisation?: string; caller_phone?: string }) => {
      caller_phone = clean(caller_phone);
      ticket_ref = clean(ticket_ref);
      if (ticket_ref) {
        const t = getTicketByRef(ticket_ref);
        if (!t) {
          return ok({
            found: false,
            speak: "I could not find that reference. Could you read it out again for me?",
          });
        }
        return ok({
          found: true,
          ticket: t,
          speak: `Ticket ${spokenRef(t.ticket_ref)} is currently ${t.status.replace("_", " ")} with ${t.assigned_team}, last updated ${new Date(t.updated_at).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "Europe/London" })}.`,
        });
      }
      if (caller_name || normalisePhone(caller_phone)) {
        const who = findCustomerByName(caller_name, organisation) ?? findCustomerByPhone(caller_phone);
        const list = (who ? getTicketsForCustomer(who) : caller_name ? getTicketsByName(caller_name, organisation) : getTicketsByPhone(caller_phone!)).slice(0, 3);
        if (!list.length) {
          return ok({ found: false, speak: "I can't see any tickets for you. Do you have a reference?" });
        }
        return ok({
          found: true,
          tickets: list.map((t) => ({
            ticket_ref: t.ticket_ref,
            category: t.category,
            severity: t.severity,
            status: t.status,
            updated_at: t.updated_at,
          })),
          speak: `I can see ${list.length} recent ticket${list.length > 1 ? "s" : ""} for you. The latest is ${spokenRef(list[0].ticket_ref)}, which is ${list[0].status.replace("_", " ")}.`,
        });
      }
      return fail("missing_input", "Provide ticket_ref, or the caller_name and organisation.");
    }),
  );

  server.registerTool(
    "add_ticket_update",
    {
      title: "Add an update to a ticket",
      description:
        "Add what the caller has just told you to an existing ticket, so the incident handler sees it on the ticket straight away. Use for a caller ringing back with new information, or to record that the caller says the issue is fixed.",
      inputSchema: {
        ticket_ref: z.string().describe("A reference returned by create_ticket or get_ticket_status in this call, e.g. SEC-240981"),
        update: z.string().describe("One to three plain sentences: what the caller has told you"),
        caller_says_resolved: z.boolean().optional().describe("True only if the caller says the issue is fully fixed"),
      },
    },
    safe(({ ticket_ref, update, caller_says_resolved }: { ticket_ref: string; update: string; caller_says_resolved?: boolean }) => {
      const t = getTicketByRef(clean(ticket_ref) ?? "");
      if (!t) {
        return fail("unknown_ticket_ref", `${ticket_ref} does not exist. Only use a reference returned by create_ticket or get_ticket_status.`);
      }
      const text = update?.trim();
      if (!text) return fail("missing_input", "Provide the update in one to three sentences.");
      const reopen = t.status === "resolved" || t.status === "closed";
      const updated = updateTicket(t.ticket_ref, {
        note: "Update from caller: " + text + (caller_says_resolved ? " The caller says the issue is now fixed." : ""),
        status: reopen && !caller_says_resolved ? "in_progress" : undefined,
        author: "Aggie",
      })!;
      return ok({
        updated: true,
        ticket_ref: updated.ticket_ref,
        status: updated.status,
        reopened: reopen && !caller_says_resolved,
        speak: `Thanks, I've added that to ticket ${spokenRef(updated.ticket_ref)} so the team can see it straight away.`,
      });
    }),
  );
}
