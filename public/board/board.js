"use strict";
// Ironwatch incident desk. Everything shown comes from what Aggie records through the MCP
// (tickets, call logs, customers, incidents) via /board/api. Server text is always set with
// textContent, never as HTML.

(function () {
  var POLL_MS = 3000;
  var TARGET_MIN = { P1: 15, P2: 60, P3: 240, P4: 480 };
  var PRIORITY = { P1: "Urgent", P2: "High", P3: "Normal", P4: "Low" };
  var TARGET_TEXT = { P1: "15 minutes", P2: "1 hour", P3: "4 hours", P4: "8 hours" };
  var SEV_ORDER = { P1: 0, P2: 1, P3: 2, P4: 3 };
  var OPEN = ["new", "triaged", "in_progress", "escalated"];
  var CATEGORY = { ransomware: "Ransomware", phishing: "Phishing", account_compromise: "Account compromise", malware: "Malware", data_breach: "Data breach", ddos: "DDoS attack", lost_device: "Lost device", other: "Other incident" };
  var STATUS = { new: "New", triaged: "Triaged", in_progress: "Open", escalated: "Escalated", resolved: "Solved", closed: "Closed" };
  var LETTER = { new: "N", triaged: "T", in_progress: "O", escalated: "E", resolved: "S", closed: "C" };
  var REASON = { new_incident: "New incident", existing_ticket: "Chasing a ticket", failed_verification: "Failed verification", other: "General enquiry" };
  var INC_STATUS = { investigating: "Investigating", identified: "Identified", monitoring: "Monitoring", resolved: "Resolved" };
  var MACROS = [
    ["Called the client back", "Called the client back and confirmed the details Aggie logged."],
    ["Device isolated", "Affected device confirmed isolated from the network."],
    ["Password reset and sessions revoked", "Password reset and all active sessions revoked. User told to sign in again."],
    ["Phishing email blocked", "Sender and links blocked across the tenant. Copies removed from mailboxes."],
    ["Handed to Major Incident Response", "Handed to Major Incident Response for containment."],
    ["Client told it is part of a known incident", "Told the client this is part of a known incident and they'll get updates from us."],
  ];

  var state = null, lastOk = 0, paused = false;
  var seenT = null, seenI = null, fresh = new Set();
  var ui = { q: "", cursor: null, lastList: "#/views/unsolved" };
  var drafts = {}, detail = {};

  // ---------- helpers ----------
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "text") n.textContent = v;
      else if (k === "dataset") Object.assign(n.dataset, v);
      else if (k.slice(0, 2) === "on") n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    (kids || []).forEach(function (c) { if (c !== null && c !== undefined && c !== false) n.append(c); });
    return n;
  }
  function ico(name) {
    var s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("class", "i"); s.setAttribute("aria-hidden", "true");
    var u = document.createElementNS("http://www.w3.org/2000/svg", "use"); u.setAttribute("href", "#i-" + name); s.appendChild(u);
    return s;
  }
  function pref(k, d) { try { var v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } }
  function setPref(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  var TZ = "Europe/London";
  var fTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: TZ });
  var fDay = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: TZ });
  function ms(iso) { return new Date(iso).getTime(); }
  function sameDay(d) { return new Date().toDateString() === d.toDateString(); }
  function when(iso) { if (!iso) return "Unknown"; var uk = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ ,T]+(\d{1,2}):(\d{2}))?$/.exec(String(iso).trim()); var d = uk ? new Date(+uk[3], uk[2] - 1, +uk[1], +(uk[4] || 0), +(uk[5] || 0)) : new Date(iso); if (isNaN(d)) return iso; return sameDay(d) ? fTime.format(d) : fDay.format(d) + ", " + fTime.format(d); }
  function short(iso) { var d = new Date(iso); return isNaN(d) ? "" : sameDay(d) ? fTime.format(d) : fDay.format(d); }
  function dur(m) { m = Math.max(0, Math.round(m)); if (m < 60) return m + "m"; var h = Math.floor(m / 60); if (h < 48) return h + "h " + String(m % 60).padStart(2, "0") + "m"; return Math.floor(h / 24) + "d"; }
  function isOpen(t) { return OPEN.indexOf(t.status) !== -1; }
  function isWaiting(t) { return isOpen(t) && !t.first_response_at; }
  function targetAt(t) { return ms(t.created_at) + TARGET_MIN[t.severity] * 60000; }
  function minsLeft(t) { return (targetAt(t) - Date.now()) / 60000; }
  function overdue(t) { return isWaiting(t) && minsLeft(t) < 0; }
  function what(t) { return (CATEGORY[t.category] || t.category) + " on " + t.affected_system; }
  function initials(n) { return (n || "").split(/\s+/).filter(Boolean).slice(0, 2).map(function (w) { return w[0].toUpperCase(); }).join("") || "?"; }
  function refNo(r) { return "#" + String(r).replace(/^SEC-/, ""); }
  function phone(p) { if (!p) return "Not given"; var d = String(p).replace(/[^0-9+]/g, ""); if (/^\+447\d{9}$/.test(d)) return "+44 " + d.slice(3, 7) + " " + d.slice(7); if (/^07\d{9}$/.test(d)) return d.slice(0, 5) + " " + d.slice(5); return p; }
  function myName() { return pref("iw_name", ""); }
  function badge(s) { return el("span", { class: "st", dataset: { s: s }, title: STATUS[s] || s, text: LETTER[s] || "?" }); }
  function idv(v) {
    var icon = v === "Verified" ? "verified" : v === "Failed" ? "failed" : "unverified";
    return el("span", { class: "idv", dataset: { v: v || "none" } }, [v ? ico(icon) : null, v || "No call log"]);
  }
  function sla(t) {
    if (isWaiting(t)) {
      var left = minsLeft(t);
      if (left < 0) return el("span", { class: "sla red", title: "Past the response target" }, [ico("clock"), "-" + dur(-left)]);
      return el("span", { class: "sla " + (left < TARGET_MIN[t.severity] * 0.5 ? "red" : "amber"), title: "Time left to respond" }, [ico("clock"), dur(left)]);
    }
    return el("span", { class: "sla grey", text: isOpen(t) ? "Responded" : STATUS[t.status] });
  }

  function api(path, opts) {
    opts = Object.assign({ credentials: "same-origin", cache: "no-store" }, opts || {});
    if (myName()) opts.headers = Object.assign({}, opts.headers || {}, { "X-Board-Name": myName() });
    return fetch(path, opts).then(function (r) {
      if (r.status === 401) { location.href = "/board"; throw new Error("Signed out"); }
      return r.json().then(function (d) { if (!r.ok) throw new Error(d.message || "The desk didn't accept that."); return d; });
    });
  }
  function post(path, body) { return api(path, { method: "POST", headers: { "Content-Type": "application/json", "X-Board-Request": "1" }, body: JSON.stringify(body) }); }

  // ---------- live updates ----------
  var timer = null, inFlight = false, again = false;
  function poll() {
    if (paused) return;
    if (inFlight) { again = true; return; }
    inFlight = true; clearTimeout(timer);
    api("/board/api/state").then(function (d) {
      lastOk = Date.now();
      var changed = !state || d.version !== state.version;
      var newT = seenT ? d.tickets.filter(function (t) { return !seenT.has(t.ticket_ref); }) : [];
      var newI = seenI ? d.incidents.filter(function (i) { return !seenI.has(i.incident_ref); }) : [];
      seenT = new Set(d.tickets.map(function (t) { return t.ticket_ref; }));
      seenI = new Set(d.incidents.map(function (i) { return i.incident_ref; }));
      newT.forEach(function (t) { fresh.add(t.ticket_ref); });
      state = d;
      chrome();
      if (changed) route(false);
      newT.slice(0, 3).forEach(function (t) {
        toast("", "Aggie raised " + refNo(t.ticket_ref) + ", " + PRIORITY[t.severity], what(t) + " for " + t.caller_name + (t.organisation ? ", " + t.organisation : ""), "Open ticket", "#/tickets/" + encodeURIComponent(t.ticket_ref));
      });
      newI.forEach(function (i) { toast("inc", "Possible outbreak", i.title + ". Aggie is now telling callers Ironwatch is aware.", "Open " + i.incident_ref, "#/views/inc-" + encodeURIComponent(i.incident_ref)); });
    }).catch(function () {}).finally(function () {
      inFlight = false; live();
      if (again) { again = false; poll(); } else if (!paused) timer = setTimeout(poll, POLL_MS);
    });
  }
  function live() {
    var off = !paused && (!lastOk || Date.now() - lastOk > POLL_MS * 3);
    document.body.classList.toggle("offline", off);
    $("live").setAttribute("aria-pressed", String(paused));
    $("live-text").textContent = paused ? "updates paused" : !lastOk ? "connecting" : off ? "reconnecting" : "on the incident line";
    $("live").title = paused ? "Resume live updates" : "Live updates on. Click to pause.";
  }
  $("live").addEventListener("click", function () { paused = !paused; live(); if (!paused) poll(); else clearTimeout(timer); });

  function toast(kind, title, body, action, href) {
    var box = el("div", { class: "toast" + (kind ? " " + kind : ""), role: "status" }, [
      kind === "inc" ? ico("radar") : ico("inbox"),
      el("div", null, [el("b", { text: title }), body, el("br"), el("a", { href: href, text: action, onclick: function () { box.remove(); } })]),
      el("button", { type: "button", "aria-label": "Dismiss", onclick: function () { box.remove(); } }, [ico("x")]),
    ]);
    var shelf = $("toasts"); shelf.prepend(box);
    while (shelf.children.length > 3) shelf.lastElementChild.remove();
    setTimeout(function () { box.remove(); }, 15000);
  }

  function chrome() {
    var open = state.tickets.filter(isOpen), waiting = open.filter(isWaiting);
    function dot(id, n, quiet) { var d = $(id); d.hidden = !n; d.textContent = String(n); d.classList.toggle("quiet", !!quiet); }
    dot("n-tickets", waiting.length || open.length, !waiting.length);
    var failed = state.calls.filter(function (c) { return c.verification_status === "Failed"; }).length;
    dot("n-calls", failed);
    var liveInc = state.incidents.filter(function (i) { return i.status !== "resolved"; });
    dot("n-incidents", liveInc.length, !liveInc.some(function (i) { return i.auto_detected; }));
    $("me-initials").textContent = initials(myName() || (state.password_required ? state.signed_in_as : "") || "Incident handler");
    $("me").title = (myName() || "Incident handler") + ". Click to change your name.";
    document.title = (waiting.length ? "(" + waiting.length + ") " : "") + "Ironwatch";
    drawTabs();
  }

  // ---------- open-ticket tabs ----------
  function tabList() { try { return JSON.parse(pref("iw_tabs", "[]")).slice(0, 8); } catch (e) { return []; } }
  function setTabs(a) { setPref("iw_tabs", JSON.stringify(a)); }
  function addTab(ref) { var a = tabList().filter(function (r) { return r !== ref; }); a.push(ref); setTabs(a.slice(-6)); }
  function drawTabs() {
    var r = parse(), list = tabList().filter(function (ref) { return !state || state.tickets.some(function (t) { return t.ticket_ref === ref; }); });
    var nodes = [el("a", { class: "tab tab-views", role: "tab", href: ui.lastList, "aria-selected": String(r.view !== "tickets") }, [ico("views"), el("b", { text: "Views" })])];
    list.forEach(function (ref) {
      var t = state && state.tickets.find(function (x) { return x.ticket_ref === ref; });
      nodes.push(el("a", { class: "tab", role: "tab", href: "#/tickets/" + encodeURIComponent(ref), "aria-selected": String(r.view === "tickets" && r.arg === ref), title: t ? what(t) : ref }, [
        t ? badge(t.status) : null, el("b", { text: t ? what(t) : ref }), el("span", { text: refNo(ref) }),
        el("button", { class: "close", type: "button", "aria-label": "Close " + ref, onclick: function (e) {
          e.preventDefault(); e.stopPropagation();
          setTabs(tabList().filter(function (x) { return x !== ref; }));
          if (parse().arg === ref) go(ui.lastList); else drawTabs();
        } }, [ico("x")]),
      ]));
    });
    $("tabs").replaceChildren.apply($("tabs"), nodes);
  }

  // ---------- routing ----------
  function parse() {
    var p = location.hash.replace(/^#\/?/, "").split("/");
    var v = p[0] || "views", a = p[1] ? decodeURIComponent(p[1]) : null;
    if (v === "queue" || v === "overview") { v = a ? "tickets" : "views"; if (!a) a = "unsolved"; }
    if (v === "views" && !a) a = "unsolved";
    if (v === "calls" && !a) a = "all";
    return { view: v, arg: a };
  }
  function go(h) { if (location.hash !== h) location.hash = h; else route(true); }
  window.addEventListener("hashchange", function () { route(true); });

  function route(navigated) {
    if (!state) return;
    var r = parse();
    var nav = r.view === "tickets" ? "views" : r.view;
    document.querySelectorAll("[data-nav]").forEach(function (a) { if (a.dataset.nav === nav) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
    if (r.view !== "tickets") ui.lastList = location.hash || "#/views/unsolved";
    if (r.view === "tickets") { addTab(r.arg); fresh.delete(r.arg); renderTicket(r.arg, navigated); }
    else if (r.view === "calls") renderList("calls", r.arg, navigated);
    else if (r.view === "incidents") renderList("incidents", null, navigated);
    else renderList("views", r.arg, navigated);
    drawTabs();
  }

  // ---------- views (saved filters) ----------
  function rank(a, b) {
    if (isOpen(a) !== isOpen(b)) return isOpen(a) ? -1 : 1;
    if (!isOpen(a)) return b.updated_at.localeCompare(a.updated_at);
    if (isWaiting(a) !== isWaiting(b)) return isWaiting(a) ? -1 : 1;
    if (isWaiting(a)) return minsLeft(a) - minsLeft(b);
    return SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.created_at.localeCompare(b.created_at);
  }
  function viewDefs() {
    var defs = [
      ["unsolved", "All unsolved tickets", isOpen, "Sorted by response target"],
      ["waiting", "Waiting for a handler", isWaiting, "Nobody has responded yet"],
      ["late", "Past response target", overdue, "Respond to these first"],
      ["worked", "Being worked", function (t) { return isOpen(t) && !isWaiting(t); }, "A handler has responded"],
      ["today", "Raised by Aggie today", function (t) { return sameDay(new Date(t.created_at)); }, "Every ticket Aggie raised today"],
      ["solved", "Recently solved", function (t) { return !isOpen(t); }, "Solved and closed tickets"],
      ["all", "All tickets", function () { return true; }, "Every ticket on the desk"],
    ];
    state.incidents.filter(function (i) { return i.status !== "resolved" || i.linked_tickets.length; }).forEach(function (i) {
      defs.push(["inc-" + i.incident_ref, i.incident_ref + " " + i.title, function (t) { return t.linked_incident_ref === i.incident_ref; }, "Tickets linked to this incident", i]);
    });
    return defs;
  }
  function countOf(fn) { return state.tickets.filter(fn).length; }

  function sidebar(kind, arg) {
    var defs = viewDefs();
    function link(href, label, n, current, alarm) { return el("a", { title: label, class: "vlink" + (alarm && n ? " alarm" : ""), href: href, "aria-current": current ? "page" : null }, [el("div", { text: label }), el("span", { text: String(n) })]); }
    var nodes = [el("h2", { text: "Views" })];
    defs.filter(function (d) { return d[0].indexOf("inc-") !== 0; }).forEach(function (d) { nodes.push(link("#/views/" + d[0], d[1], countOf(d[2]), kind === "views" && arg === d[0], d[0] === "late")); });
    var incs = defs.filter(function (d) { return d[0].indexOf("inc-") === 0; });
    nodes.push(el("h3", { text: "Incidents" }));
    incs.forEach(function (d) { nodes.push(link("#/views/" + encodeURIComponent(d[0]), d[1], countOf(d[2]), kind === "views" && arg === d[0])); });
    nodes.push(link("#/incidents", "All incidents", state.incidents.length, kind === "incidents"));
    nodes.push(el("h3", { text: "Calls" }));
    var c = state.calls;
    [["all", "All calls", c.length], ["failed", "Failed verification", c.filter(function (x) { return x.verification_status === "Failed"; }).length],
      ["unverified", "Unverified callers", c.filter(function (x) { return x.verification_status === "Unverified"; }).length],
      ["noticket", "Calls without a ticket", c.filter(function (x) { return !x.ticket_ref; }).length]].forEach(function (v) {
      nodes.push(link("#/calls/" + v[0], v[1], v[2], kind === "calls" && arg === v[0], v[0] === "failed"));
    });
    return el("aside", { class: "views", "aria-label": "Views" }, nodes);
  }

  function outbreakBanner(skipRef) {
    var i = state.incidents.find(function (x) { return x.auto_detected && x.status !== "resolved" && x.incident_ref !== skipRef; });
    if (!i) return null;
    return el("div", { class: "banner" }, [ico("radar"), el("span", null, [el("b", { text: "Possible outbreak: " }), i.linked_tickets.length + " similar reports, opened as " + i.incident_ref + ". Aggie is now telling callers Ironwatch is aware."]),
      el("a", { href: "#/views/inc-" + encodeURIComponent(i.incident_ref), text: "Open " + i.incident_ref })]);
  }

  function renderList(kind, arg, navigated) {
    var view = $("view");
    var keepScroll = !navigated && view.querySelector(".pane") ? view.querySelector(".pane").scrollTop : 0;
    var showViews = view.querySelector(".split.show-views") && !navigated;
    var pane = kind === "calls" ? callsPane(arg) : kind === "incidents" ? incidentsPane() : ticketsPane(arg);
    var split = el("div", { class: "split" + (showViews ? " show-views" : "") }, [sidebar(kind, arg), pane]);
    view.replaceChildren(split);
    pane.scrollTop = keepScroll;
    if (navigated) view.focus({ preventScroll: true });
  }

  function viewsButton() {
    return el("button", { class: "btn views-btn", type: "button", onclick: function (e) { e.currentTarget.closest(".split").classList.toggle("show-views"); } }, [ico("views"), "Views"]);
  }

  function ticketsPane(arg) {
    var defs = viewDefs(), def = defs.find(function (d) { return d[0] === arg; }) || defs[0];
    var q = ui.q.trim().toLowerCase();
    var list = state.tickets.filter(q ? function (t) {
      return (t.ticket_ref + " " + t.caller_name + " " + (t.organisation || "") + " " + t.affected_system + " " + (CATEGORY[t.category] || "")).toLowerCase().indexOf(q) !== -1;
    } : def[2]).sort(rank);
    if (!list.some(function (t) { return t.ticket_ref === ui.cursor; })) ui.cursor = list.length ? list[0].ticket_ref : null;
    var next = state.tickets.filter(isWaiting).sort(rank)[0];
    var head = el("div", { class: "pane-head" }, [
      el("div", null, [el("h1", { text: q ? "Search results" : def[1] }), el("p", { text: list.length + (list.length === 1 ? " ticket" : " tickets") + (q ? " matching “" + ui.q + "”" : ", " + def[3].charAt(0).toLowerCase() + def[3].slice(1)) })]),
      el("div", { class: "acts" }, [viewsButton(), next ? el("a", { class: "btn btn-go", href: "#/tickets/" + encodeURIComponent(next.ticket_ref), title: "Open the ticket closest to its response target" }, ["Take next ticket"]) : null]),
    ]);
    var inc = def[4];
    var incNote = inc ? el("div", { class: "banner" }, [ico("radar"), el("span", null, [el("b", { text: INC_STATUS[inc.status] + ": " }), inc.caller_guidance]), el("a", { href: "#/incidents", text: "All incidents" })]) : null;
    var rows = list.map(function (t) {
      var href = "#/tickets/" + encodeURIComponent(t.ticket_ref);
      return el("tr", { class: (ui.cursor === t.ticket_ref ? "cursor" : "") + (fresh.has(t.ticket_ref) ? " fresh" : ""), dataset: { ref: t.ticket_ref }, onclick: function (e) { if (!e.target.closest("a")) go(href); } }, [
        el("td", null, [badge(t.status)]),
        el("td", { class: "subj" }, [el("a", { href: href, text: what(t) }),
          t.linked_incident_ref ? el("span", { class: "tag", text: t.linked_incident_ref }) : null,
          fresh.has(t.ticket_ref) ? el("span", { class: "tag new", text: "New" }) : null,
          el("small", { text: refNo(t.ticket_ref) + (t.organisation ? ", " + t.organisation : "") })]),
        el("td", { class: "c-caller", text: t.caller_name }),
        el("td", { class: "c-identity" }, [idv(t.verification_status)]),
        el("td", { class: "c-priority" }, [el("span", { class: "pr", dataset: { sev: t.severity }, text: PRIORITY[t.severity] })]),
        el("td", null, [sla(t)]),
        el("td", { class: "c-assignee" }, [el("span", { class: "who" }, [el("span", { class: "av", text: initials(t.assigned_team) }), t.assigned_team])]),
        el("td", { class: "c-raised", text: short(t.created_at), title: when(t.created_at) }),
      ]);
    });
    var table = rows.length ? el("table", { class: "grid" }, [
      el("thead", null, [el("tr", null, [el("th", null, [el("span", { class: "sr", text: "Status" })]), el("th", { text: "Subject" }), el("th", { class: "c-caller", text: "Caller" }), el("th", { class: "c-identity", text: "Identity" }), el("th", { class: "c-priority", text: "Priority" }), el("th", { text: "Next response" }), el("th", { class: "c-assignee", text: "Assignee" }), el("th", { class: "c-raised", text: "Raised" })])]),
      el("tbody", null, rows),
    ]) : el("div", { class: "empty" }, [el("b", { text: q ? "No tickets match “" + ui.q + "”" : "No tickets in this view" }), q ? "Try a ticket number, caller, organisation or system." : "When Aggie raises a ticket it appears here straight away."]);
    return el("section", { class: "pane", "aria-label": def[1] }, [head, inc ? incNote : outbreakBanner(), table]);
  }

  function callsPane(arg) {
    var names = { all: "All calls", failed: "Failed verification", unverified: "Unverified callers", noticket: "Calls without a ticket" };
    var list = state.calls.filter(function (c) {
      return arg === "failed" ? c.verification_status === "Failed" : arg === "unverified" ? c.verification_status === "Unverified" : arg === "noticket" ? !c.ticket_ref : true;
    });
    var head = el("div", { class: "pane-head" }, [el("div", null, [el("h1", { text: names[arg] || names.all }), el("p", { text: list.length + (list.length === 1 ? " call" : " calls") + " logged by Aggie, newest first" })]), el("div", { class: "acts" }, [viewsButton()])]);
    var rows = list.map(function (c) {
      var href = c.ticket_ref ? "#/tickets/" + encodeURIComponent(c.ticket_ref) : null;
      return el("tr", { onclick: href ? function (e) { if (!e.target.closest("a")) go(href); } : null, style: href ? null : "cursor:default" }, [
        el("td", null, [c.verification_status === "Failed" ? el("span", { class: "st", dataset: { s: "alert" }, text: "!", title: "Failed verification" }) : el("span", { class: "av", text: initials(c.caller_name || "?") })]),
        el("td", { class: "subj" }, [el("b", { text: c.caller_name || "Unknown caller" }), el("small", { text: c.organisation || "Organisation not given" })]),
        el("td", { class: "c-identity" }, [idv(c.verification_status)]),
        el("td", { class: "c-priority", text: REASON[c.call_reason] || c.call_reason }),
        el("td", null, [href ? el("a", { href: href, style: "color:var(--brand);font-weight:600", text: refNo(c.ticket_ref) }) : el("span", { class: "muted", text: "None" })]),
        el("td", { class: "subj", style: "min-width:280px" }, [c.summary, c.notes ? el("div", { class: "internal", style: "margin-top:6px" }, [el("small", null, [ico("lock"), "Flag for the handler"]), c.notes]) : null]),
        el("td", { class: "c-raised", text: short(c.logged_at), title: when(c.logged_at) }),
      ]);
    });
    var table = rows.length ? el("table", { class: "grid" }, [
      el("thead", null, [el("tr", null, [el("th", null, [el("span", { class: "sr", text: "Caller" })]), el("th", { text: "Caller" }), el("th", { class: "c-identity", text: "Identity" }), el("th", { class: "c-priority", text: "Reason" }), el("th", { text: "Ticket" }), el("th", { text: "Aggie's summary" }), el("th", { class: "c-raised", text: "Time" })])]),
      el("tbody", null, rows),
    ]) : el("div", { class: "empty" }, [el("b", { text: "No calls here" }), "Aggie logs every call she handles, including failed verification."]);
    return el("section", { class: "pane", "aria-label": "Calls" }, [head, table]);
  }

  function incidentsPane() {
    var list = state.incidents.slice().sort(function (a, b) {
      var ar = a.status === "resolved", br = b.status === "resolved";
      return ar !== br ? (ar ? 1 : -1) : b.started_at.localeCompare(a.started_at);
    });
    var head = el("div", { class: "pane-head" }, [el("div", null, [el("h1", { text: "Incidents" }), el("p", { text: "Problems hitting several clients at once. Aggie tells matching callers Ironwatch is aware. Three similar reports in an hour open one automatically." })]), el("div", { class: "acts" }, [viewsButton()])]);
    var cards = list.map(function (i) {
      var resolved = i.status === "resolved";
      var msg = el("span", { class: "muted", role: "status" });
      var btn = el("button", { class: "btn" + (resolved ? "" : " btn-go"), type: "button", text: resolved ? "Reopen" : "Mark resolved" });
      btn.addEventListener("click", function () {
        btn.disabled = true; msg.textContent = "Saving";
        post("/board/api/incidents/" + encodeURIComponent(i.incident_ref), { status: resolved ? "investigating" : "resolved" })
          .then(function () { msg.textContent = resolved ? "Reopened" : "Resolved"; poll(); })
          .catch(function (e) { msg.textContent = e.message; btn.disabled = false; });
      });
      return el("article", { class: "inc" + (resolved ? " done" : i.auto_detected ? " hot" : "") }, [
        el("div", null, [
          el("div", { class: "inc-meta" }, [el("b", { text: i.incident_ref }), el("span", { class: "istat" + (resolved ? "" : " live"), text: INC_STATUS[i.status] || i.status }),
            el("span", { text: (i.auto_detected ? "Detected automatically " : "Opened ") + when(i.started_at) + (resolved && i.resolved_at ? ", resolved " + when(i.resolved_at) : "") })]),
          el("h2", { text: i.title }),
          el("div", { class: "chips" }, i.affected_systems.map(function (s) { return el("span", { text: s }); })),
          el("div", { class: "internal" }, [el("small", null, [ico("headset"), "What Aggie tells callers"]), i.caller_guidance]),
        ]),
        el("div", { class: "inc-side" }, [
          el("b", { text: i.linked_tickets.length ? i.linked_tickets.length + " linked " + (i.linked_tickets.length === 1 ? "ticket" : "tickets") : "No linked tickets yet" }),
          i.linked_tickets.length ? el("div", null, i.linked_tickets.map(function (r) { return el("a", { href: "#/tickets/" + encodeURIComponent(r), text: refNo(r) }); })) : null,
          el("div", null, [btn, " ", msg]),
        ]),
      ]);
    });
    return el("section", { class: "pane", "aria-label": "Incidents" }, [head, cards.length ? el("div", { class: "incs" }, cards) : el("div", { class: "empty" }, [el("b", { text: "No incidents" }), "They appear here when opened or detected."])]);
  }

  // ---------- ticket ----------
  function renderTicket(ref, navigated) {
    var view = $("view");
    if (navigated || !view.querySelector(".ticket[data-ref='" + ref + "']")) {
      view.replaceChildren(el("div", { class: "ticket", dataset: { ref: ref } }, [el("div", { class: "props" }), el("div", { class: "conv" }, [el("div", { class: "conv-head" }, [el("p", { class: "muted", text: "Opening " + refNo(ref) })])]), el("div", { class: "ctx" })]));
    }
    api("/board/api/tickets/" + encodeURIComponent(ref)).then(function (d) {
      if (parse().arg !== ref) return;
      detail[ref] = d;
      drawTicket(d, navigated);
    }).catch(function (e) {
      view.replaceChildren(el("div", { class: "pane" }, [el("div", { class: "empty" }, [el("b", { text: "Couldn't open " + ref }), e.message, el("br"), el("a", { href: ui.lastList, style: "color:var(--brand);font-weight:600", text: "Back to views" })])]));
    });
  }

  function save(t, payload, msg, btns, ta) {
    msg.className = "msg"; msg.textContent = "Saving";
    btns.forEach(function (b) { b.disabled = true; });
    return post("/board/api/tickets/" + encodeURIComponent(t.ticket_ref), payload)
      .then(function () { drafts[t.ticket_ref] = ""; if (ta && payload.note) ta.value = ""; msg.textContent = payload.status ? "Submitted as " + STATUS[payload.status] : "Note added"; poll(); })
      .catch(function (e) { msg.className = "msg err"; msg.textContent = e.message; btns.forEach(function (b) { b.disabled = false; }); });
  }

  function drawTicket(d, navigated) {
    var t = d.ticket, calls = d.calls || [], inc = d.incident, cust = d.customer;
    var summary = state.tickets.find(function (x) { return x.ticket_ref === t.ticket_ref; }) || t;
    var view = $("view"), old = view.querySelector(".thread");
    var threadScroll = old && !navigated ? old.scrollTop : null;
    var focused = document.activeElement && document.activeElement.id === "note";
    var oldTa = $("note"); if (oldTa && oldTa.dataset.ref === t.ticket_ref) drafts[t.ticket_ref] = oldTa.value;

    // left: ticket fields
    var tags = [t.category, "raised_by_aggie", cust && cust.tier ? cust.tier + "_tier" : null, calls[0] ? calls[0].verification_status.toLowerCase() : null, t.linked_incident_ref ? "known_incident" : null].filter(Boolean);
    function field(label, value, cls) { return el("div", { class: "field" }, [el("span", { class: "lbl", text: label }), el("div", { class: "box" + (cls ? " " + cls : "") }, [value])]); }
    var props = el("aside", { class: "props", "aria-label": "Ticket fields" }, [
      field("Caller", t.caller_name),
      field("Organisation", t.organisation || "Not given"),
      field("Assignee", el("span", { class: "who" }, [el("span", { class: "av", text: initials(t.assigned_team) }), t.assigned_team])),
      el("div", { class: "two" }, [field("Category", CATEGORY[t.category] || t.category), field("Priority", t.severity + " " + PRIORITY[t.severity], t.severity === "P1" ? "urgent" : "")]),
      field("Affected system", t.affected_system),
      field("Discovered", t.time_detected ? when(t.time_detected) : "Not given"),
      field("Linked incident", inc ? el("a", { href: "#/views/inc-" + encodeURIComponent(inc.incident_ref), text: inc.incident_ref }) : el("span", { class: "muted", text: "None" })),
      el("div", { class: "field" }, [el("span", { class: "lbl", text: "Tags" }), el("div", { class: "chips" }, tags.map(function (x) { return el("span", { text: x }); }))]),
    ]);

    // middle: conversation
    var thread = [];
    var firstCall = calls[0];
    function callCard(c) {
      return el("dl", { class: "callcard" }, [el("dt", { text: "Call reason" }), el("dd", { text: REASON[c.call_reason] || c.call_reason }),
        el("dt", { text: "Identity" }), el("dd", null, [idv(c.verification_status)]),
        el("dt", { text: "Transfer" }), el("dd", { text: c.transfer_priority || "Not set" }),
        el("dt", { text: "Call ID" }), el("dd", { text: c.call_id })]);
    }
    thread.push(el("div", { class: "ev" }, [el("span", { class: "ev-av aggie-av" }, [ico("headset")]), el("div", null, [
      el("div", { class: "ev-top" }, [el("b", { text: "Aggie" }), el("span", { text: firstCall ? "Logged the call and raised this ticket" : "Raised this ticket" }), el("time", { text: when(t.created_at) })]),
      firstCall ? callCard(firstCall) : null,
      el("p", { text: t.description }),
      el("p", null, [el("b", { text: "Already done by the caller: " }), t.containment_actions_taken && t.containment_actions_taken.length ? t.containment_actions_taken.join("; ") + "." : "nothing reported."]),
      firstCall && firstCall.summary ? el("p", null, [el("b", { text: "Call summary: " }), firstCall.summary]) : null,
      firstCall && firstCall.advice_given ? el("p", null, [el("b", { text: "Advice given: " }), firstCall.advice_given]) : null,
    ])]));
    if (firstCall && firstCall.notes) thread.push(el("div", { class: "ev" }, [el("span", { class: "ev-av aggie-av" }, [ico("headset")]), el("div", null, [
      el("div", { class: "ev-top" }, [el("b", { text: "Aggie" }), el("span", { text: "Internal note" }), el("time", { text: when(firstCall.logged_at) })]),
      el("div", { class: "internal" }, [el("small", null, [ico("lock"), "Internal"]), firstCall.notes]),
    ])]));
    thread.push(el("div", { class: "sys" }, [ico("clock"), "Set to " + t.severity + " " + PRIORITY[t.severity] + " and assigned to " + t.assigned_team + " by Ironwatch rules"]));
    calls.slice(1).forEach(function (c) {
      thread.push(el("div", { class: "ev" }, [el("span", { class: "ev-av aggie-av" }, [ico("headset")]), el("div", null, [
        el("div", { class: "ev-top" }, [el("b", { text: "Aggie" }), el("span", { text: "Logged another call about this ticket" }), el("time", { text: when(c.logged_at) })]),
        callCard(c), el("p", { text: c.summary }), c.notes ? el("div", { class: "internal" }, [el("small", null, [ico("lock"), "Internal"]), c.notes]) : null,
      ])]));
    });
    (t.notes || []).forEach(function (n) {
      if (n.kind === "status") thread.push(el("div", { class: "sys" }, [ico("check"), n.text + " by " + n.author + ", " + when(n.at)]));
      else thread.push(el("div", { class: "ev" }, [el("span", { class: "ev-av", text: initials(n.author) }), el("div", null, [
        el("div", { class: "ev-top" }, [el("b", { text: n.author }), el("span", { text: "Internal note" }), el("time", { text: when(n.at) })]),
        el("div", { class: "internal" }, [el("small", null, [ico("lock"), "Internal"]), n.text]),
      ])]));
    });

    // composer with "Submit as" status
    var ta = el("textarea", { id: "note", "aria-label": "Internal note", placeholder: "Add a note for the team: what you did, found or told the client" });
    ta.dataset.ref = t.ticket_ref;
    ta.value = drafts[t.ticket_ref] || "";
    ta.addEventListener("input", function () { drafts[t.ticket_ref] = ta.value; });
    var choices = [["in_progress", "Open"], ["escalated", "Escalated"], ["resolved", "Solved"], ["closed", "Closed"]];
    var target = t.status === "new" || t.status === "triaged" || t.status === "escalated" ? "in_progress" : t.status;
    var msg = el("span", { class: "msg", role: "status" });
    var main = el("button", { class: "btn btn-go", type: "button", id: "submit", text: "Submit as " + STATUS[target] });
    var more = el("button", { class: "btn btn-go more", type: "button", "aria-label": "Choose a status", "aria-haspopup": "true", "aria-expanded": "false" }, [ico("chev")]);
    var menu = el("div", { class: "menu", role: "menu", hidden: true }, choices.map(function (c) {
      return el("button", { type: "button", role: "menuitem", class: c[0] === t.status ? "on" : null, onclick: function () { target = c[0]; main.textContent = "Submit as " + c[1]; menu.hidden = true; more.setAttribute("aria-expanded", "false"); main.focus(); } }, [el("span", { class: "st", dataset: { s: c[0] }, text: LETTER[c[0]] }), c[1]]);
    }));
    more.addEventListener("click", function () { menu.hidden = !menu.hidden; more.setAttribute("aria-expanded", String(!menu.hidden)); if (!menu.hidden) menu.querySelector("button").focus(); });
    main.addEventListener("click", function () {
      var payload = {};
      if (ta.value.trim()) payload.note = ta.value.trim();
      if (target !== t.status) payload.status = target;
      if (!payload.note && !payload.status) { msg.className = "msg err"; msg.textContent = "Write a note or choose a different status."; ta.focus(); return; }
      save(t, payload, msg, [main, more], ta);
    });
    var macroMenu = el("div", { class: "menu", role: "menu", hidden: true, style: "bottom:38px" }, MACROS.map(function (m) {
      return el("button", { type: "button", role: "menuitem", text: m[0], onclick: function () { ta.value = (ta.value.trim() ? ta.value.trim() + "\n" : "") + m[1]; drafts[t.ticket_ref] = ta.value; macroMenu.hidden = true; ta.focus(); } });
    }));
    var macroBtn = el("button", { class: "btn", type: "button", "aria-haspopup": "true" }, ["Apply macro", ico("chev")]);
    macroBtn.addEventListener("click", function () { macroMenu.hidden = !macroMenu.hidden; if (!macroMenu.hidden) macroMenu.querySelector("button").focus(); });

    var conv = el("section", { class: "conv", "aria-label": "Conversation" }, [
      el("div", { class: "conv-head" }, [
        el("a", { class: "btn back", href: ui.lastList, style: "margin-bottom:10px" }, [ico("back"), "Views"]),
        el("h1", { text: what(t) }),
        el("div", { class: "meta" }, [el("span", { class: "pill", dataset: { s: t.status }, text: STATUS[t.status] }), el("span", { class: "pill pill-pr", dataset: { sev: t.severity }, text: PRIORITY[t.severity] }), el("span", { text: refNo(t.ticket_ref) }), el("span", { text: "Raised by Aggie by phone, " + when(t.created_at) })]),
      ]),
      el("div", { class: "thread" }, thread),
      el("div", null, [
        el("div", { class: "composer" }, [el("span", { class: "ctab", text: "Internal note" }), ta]),
        el("div", { class: "foot" }, [el("span", { class: "macro" }, [macroBtn, macroMenu]), msg, el("span", { class: "submit" }, [main, more, menu])]),
      ]),
    ]);

    // right: context
    var left = isWaiting(summary) ? minsLeft(summary) : null;
    var slaBox = left === null
      ? el("div", { class: "slabig grey" }, [el("b", { text: isOpen(t) ? "Met" : STATUS[t.status] }), el("span", null, [t.first_response_at ? "First response " + when(t.first_response_at) : "Ticket " + STATUS[t.status].toLowerCase(), el("br"), PRIORITY[t.severity] + " target is " + TARGET_TEXT[t.severity]])])
      : el("div", { class: "slabig " + (left < TARGET_MIN[t.severity] * 0.5 ? "red" : "amber") }, [el("b", { text: left < 0 ? "-" + dur(-left) : dur(left) }), el("span", null, [left < 0 ? "past the response target" : "left to respond", el("br"), PRIORITY[t.severity] + " target is " + TARGET_TEXT[t.severity]])]);
    var org = t.organisation;
    var others = [];
    if (org) {
      state.tickets.forEach(function (x) { if (x.organisation === org && x.ticket_ref !== t.ticket_ref) others.push({ at: x.created_at, node: el("a", { href: "#/tickets/" + encodeURIComponent(x.ticket_ref) }, [badge(x.status), el("span", null, [el("b", { text: what(x) }), el("small", { text: refNo(x.ticket_ref) + ", " + x.caller_name })]), el("time", { text: short(x.created_at) })]) }); });
      state.calls.forEach(function (c) {
        if (c.organisation === org && !c.ticket_ref) others.push({ at: c.logged_at, node: el("div", null, [c.verification_status === "Failed" ? el("span", { class: "st", dataset: { s: "alert" }, text: "!" }) : el("span", { class: "av", text: initials(c.caller_name) }),
          el("span", null, [el("b", { text: c.verification_status === "Failed" ? "Failed verification" : REASON[c.call_reason] || "Call" }), el("small", { text: (c.caller_name || "Unknown caller") + ": " + c.summary })]), el("time", { text: short(c.logged_at) })]) });
      });
    }
    others.sort(function (a, b) { return b.at.localeCompare(a.at); });
    var ctx = el("aside", { class: "ctx", "aria-label": "Caller and context" }, [
      el("div", { class: "ctx-sec" }, [el("h3", { text: "Response target" }), slaBox]),
      el("div", { class: "ctx-sec" }, [el("h3", { text: "Caller" }),
        el("div", { class: "person" }, [el("span", { class: "av", text: initials(t.caller_name) }), el("div", null, [el("b", { text: t.caller_name }), el("span", { text: [cust && cust.role, t.organisation].filter(Boolean).join(", ") || "Not matched to a customer" })])]),
        el("dl", { class: "kv" }, [el("dt", { text: "Phone" }), el("dd", { text: phone(t.caller_phone) }),
          el("dt", { text: "Client tier" }), el("dd", { class: cust && cust.tier === "critical" ? "crit" : null, text: cust && cust.tier ? cust.tier[0].toUpperCase() + cust.tier.slice(1) : "Not on file" }),
          el("dt", { text: "Customer ID" }), el("dd", { text: t.customer_id || "Not matched" }),
          el("dt", { text: "Identity" }), el("dd", null, [idv(firstCall && firstCall.verification_status)])]),
      ]),
      inc ? el("div", { class: "ctx-sec" }, [el("h3", { text: "Known incident" }), el("div", { class: "incbox" }, [el("b", { text: inc.incident_ref + ", " + (INC_STATUS[inc.status] || inc.status) }), inc.title, el("br"), el("a", { href: "#/views/inc-" + encodeURIComponent(inc.incident_ref), text: "See linked tickets" })])]) : null,
      org ? el("div", { class: "ctx-sec" }, [el("h3", null, [el("span", { text: "More from " + org }), el("span", { text: String(others.length) })]),
        others.length ? el("div", { class: "hist" }, others.slice(0, 8).map(function (o) { return o.node; })) : el("p", { class: "muted", style: "font-size:13px", text: "No other tickets or calls from this organisation." })]) : null,
    ]);

    view.replaceChildren(el("div", { class: "ticket", dataset: { ref: t.ticket_ref } }, [props, conv, ctx]));
    var th = view.querySelector(".thread");
    if (threadScroll !== null) th.scrollTop = threadScroll;
    if (focused) { var n = $("note"); n.focus(); n.setSelectionRange(n.value.length, n.value.length); }
    else if (navigated) view.focus({ preventScroll: true });
  }

  // close menus on outside click
  document.addEventListener("click", function (e) { document.querySelectorAll(".menu:not([hidden])").forEach(function (m) { if (!m.parentElement.contains(e.target)) m.hidden = true; }); });

  // ---------- search, name, keys ----------
  $("search").addEventListener("input", function (e) {
    ui.q = e.target.value;
    var r = parse();
    if (r.view !== "views") { go("#/views/unsolved"); return; }
    renderList("views", r.arg, false);
  });
  $("me").addEventListener("click", function () { $("name-input").value = myName(); $("name-modal").showModal(); $("name-input").select(); });
  $("name-modal").addEventListener("close", function () { if ($("name-modal").returnValue === "save") { setPref("iw_name", $("name-input").value.trim().slice(0, 40)); if (state) chrome(); } });

  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey || document.querySelector("dialog[open]")) return;
    var tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select") { if (e.key === "Escape") e.target.blur(); return; }
    if (e.key === "Escape") { document.querySelectorAll(".menu:not([hidden])").forEach(function (m) { m.hidden = true; }); }
    var r = parse();
    if (e.key === "/") { e.preventDefault(); $("search").focus(); return; }
    if (r.view === "views" && (e.key === "j" || e.key === "k" || e.key === "ArrowDown" || e.key === "ArrowUp")) {
      var rows = Array.prototype.slice.call(document.querySelectorAll(".grid tbody tr[data-ref]")); if (!rows.length) return;
      e.preventDefault();
      var i = rows.findIndex(function (x) { return x.classList.contains("cursor"); });
      i = (e.key === "j" || e.key === "ArrowDown") ? Math.min(rows.length - 1, i + 1) : Math.max(0, i - 1);
      rows.forEach(function (x) { x.classList.remove("cursor"); }); rows[i].classList.add("cursor"); ui.cursor = rows[i].dataset.ref;
      rows[i].scrollIntoView({ block: "nearest" }); return;
    }
    if (r.view === "views" && e.key === "Enter" && ui.cursor && !e.target.closest("a,button")) { go("#/tickets/" + encodeURIComponent(ui.cursor)); }
  });

  // Response clocks move on their own: refresh what's on screen every 20 seconds.
  setInterval(function () {
    live();
    if (!state || paused || document.activeElement === $("search")) return;
    var r = parse();
    if (r.view === "views") renderList("views", r.arg, false);
    else if (r.view === "tickets" && detail[r.arg] && document.activeElement !== $("note")) drawTicket(detail[r.arg], false);
  }, 20000);

  if (!location.hash) history.replaceState(null, "", "#/views/unsolved");
  poll();
})();
