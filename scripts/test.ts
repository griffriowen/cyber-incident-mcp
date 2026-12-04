/**
 * Runs every demo scenario against a running server, exactly as the bMA would (over MCP).
 *   npm run dev            (first terminal)
 *   npm test               (second terminal)
 * Optional: MCP_URL=https://your-domain/mcp/<key> npm test   to test the live server.
 */
import "dotenv/config";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const url = process.env.MCP_URL ?? `http://127.0.0.1:${process.env.PORT ?? 3000}/mcp/${process.env.MCP_API_KEY}`;
const client = new Client({ name: "test", version: "1.0.0" });
await client.connect(new StreamableHTTPClientTransport(new URL(url)));
const { tools } = await client.listTools();
console.log("Tools:", tools.map((t) => t.name).join(", "));

let failed = 0;
async function call(label: string, name: string, args: Record<string, string>, check: (r: any) => boolean) {
  const res = await client.callTool({ name, arguments: args });
  const r = JSON.parse((res.content as Array<{ text: string }>)[0].text);
  const pass = check(r);
  if (!pass) failed++;
  console.log(`\n${pass ? "PASS" : "FAIL"}  ${label}\n  ${name} ${JSON.stringify(args)}\n  -> ${JSON.stringify(r)}`);
  return r;
}

const run = Date.now().toString(36);
await call("Known store by name", "find_store", { store: "Swindon Old Town" }, (r) => r.found && r.store_name === "Swindon Old Town" && r.live_outages.includes("Card"));
await call("Known store by number", "find_store", { store: "28680" }, (r) => r.found && r.store_name === "Bracknell");
await call("Store with 'Domino's' in it", "find_store", { store: "Domino's Leeds store" }, (r) => r.found && r.store_name === "Leeds");
await call("Unknown store is accepted", "find_store", { store: "Little Snoring" }, (r) => r.ok && !r.found && r.store_name === "Little Snoring");
await call("Scenario 1: tills down, can't trade", "log_ticket", { store: "Swindon Old Town", issue: `All tills frozen, can't take orders (${run})`, can_trade: "no", caller_name: "Priya" }, (r) => r.priority === "P1" && r.transfer_to_agent === true && r.category === "Tills");
await call("Scenario 2: printer fault logged", "log_ticket", { store: "Leeds", issue: `Receipt printer jammed and flashing red (${run})`, can_trade: "yes" }, (r) => r.priority === "P3" && !r.transfer_to_agent && r.team === "Service Desk");
await call("Duplicate call does not create a second ticket", "log_ticket", { store: "Leeds", issue: `Receipt printer jammed and flashing red (${run})`, can_trade: "yes" }, (r) => r.duplicate === true);
await call("Scenario 3: how do I", "get_help", { question: "how do I reset the kitchen screen, it's gone blank" }, (r) => r.type === "knowledge" && r.article_id === "KB-1005");
await call("Scenario 3b: password", "get_help", { question: "I've forgotten my password" }, (r) => r.type === "knowledge" && r.article_id === "KB-1008");
await call("Scenario 4: oven is Facilities", "get_help", { question: "our oven isn't heating up" }, (r) => r.type === "redirect" && r.team === "Facilities helpdesk" && r.transfer);
await call("Scenario 4b: franchise question", "get_help", { question: "can we change our store opening hours", store: "Bracknell" }, (r) => r.type === "redirect" && r.contact.includes("South East Franchise Group"));
await call("Scenario 4c: payslip", "get_help", { question: "my payslip is wrong" }, (r) => r.type === "redirect" && r.team === "People team");
await call("Scenario 5: card outage, ticket linked", "log_ticket", { store: "Bristol", issue: `Card machine keeps declining every payment (${run})`, can_trade: "yes" }, (r) => r.linked_outage.includes("Card") && r.priority === "P2");
await call("Outage only in scope stores", "log_ticket", { store: "Glasgow", issue: `Card machine declining payments (${run})`, can_trade: "yes" }, (r) => r.linked_outage === "");
await call("No answer offers a ticket", "get_help", { question: "the floor is a funny colour" }, (r) => r.type === "none");
await call("Missing issue asks again", "log_ticket", { store: "Leeds", issue: "" }, (r) => r.ok === false);

await client.close();
console.log(failed ? `\n${failed} check(s) failed.` : "\nAll checks passed.");
process.exit(failed ? 1 : 0);
