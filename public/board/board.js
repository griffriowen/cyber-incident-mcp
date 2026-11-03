"use strict";
// Ironwatch security operations console. Polls /board/api/state and redraws the current view.
// All server data goes in with textContent, never as HTML.

(function () {
  var POLL_MS = 3000;
  var TARGET_MIN = { P1: 15, P2: 60, P3: 240, P4: 480 };
  var SEV = ["P1", "P2", "P3", "P4"];
  var SEV_ICON = { P1: "siren", P2: "octagon-alert", P3: "triangle-alert", P4: "info" };
  var SEV_ORDER = { P1: 0, P2: 1, P3: 2, P4: 3 };
  var OPEN = ["new", "triaged", "in_progress", "escalated"];
  var CATEGORY = { ransomware: "Ransomware", phishing: "Phishing", account_compromise: "Account compromise", malware: "Malware", data_breach: "Data breach", ddos: "DDoS attack", lost_device: "Lost device", other: "Other incident" };
  var STATUS = { new: "New", triaged: "Triaged", in_progress: "In progress", escalated: "Escalated", resolved: "Resolved", closed: "Closed" };
  var REASON = { new_incident: "New incident", existing_ticket: "Chasing a ticket", failed_verification: "Failed verification", other: "General enquiry" };
  var INC_STEPS = ["investigating", "identified", "monitoring", "resolved"];
  var INC_STATUS = { investigating: "Investigating", identified: "Identified", monitoring: "Monitoring", resolved: "Resolved" };
  var RANGES = { "1h": 60, "6h": 360, "24h": 1440 };

  var state = null, lastOk = 0, paused = false;
  var seenT = null, seenI = null, fresh = new Set();
  var ui = { tab: "waiting", q: "", range: pref("iw_range", "6h"), cursor: null, calls: "all" };

  // ---------- helpers ----------
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "text") n.textContent = v;
      else if (k === "dataset") Object.assign(n.dataset, v);
      else if (k === "style") n.style.cssText = v;
      else if (k.slice(0, 2) === "on") n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    (kids || []).forEach(function (c) { if (c !== null && c !== undefined && c !== false) n.append(c); });
    return n;
  }
  var NS = "http://www.w3.org/2000/svg";
  function svg(tag, attrs) { var n = document.createElementNS(NS, tag); for (var k in attrs) n.setAttribute(k, attrs[k]); return n; }
  function ico(name, cls) { var s = svg("svg", { class: "ico" + (cls ? " " + cls : ""), "aria-hidden": "true" }); s.appendChild(svg("use", { href: "#i-" + name })); return s; }
  function pref(k, d) { try { return localStorage.getItem(k) || d; } catch (e) { return d; } }
  function setPref(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  var TZ = "Europe/London";
  var fTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: TZ });
  var fDay = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: TZ });
  function ms(iso) { return new Date(iso).getTime(); }
  function when(iso) {
    if (!iso) return "Unknown";
    var d = new Date(iso);
    if (isNaN(d)) return iso;
    return new Date().toDateString() === d.toDateString() ? fTime.format(d) : fDay.format(d) + ", " + fTime.format(d);
  }
  function dur(m) {
    m = Math.max(0, Math.round(m));
    if (m < 60) return m + "m";
    var h = Math.floor(m / 60);
    if (h < 48) return h + "h " + String(m % 60).padStart(2, "0") + "m";
    return Math.floor(h / 24) + "d";
  }
  function ago(iso) {
    var m = (Date.now() - ms(iso)) / 60000;
    if (m < 1) return "Just now";
    if (m < 60) return Math.round(m) + " min ago";
    if (m < 1440) return Math.floor(m / 60) + " h ago";
    return fDay.format(new Date(iso));
  }
  function isOpen(t) { return OPEN.indexOf(t.status) !== -1; }
  function isWaiting(t) { return isOpen(t) && !t.first_response_at; }
  function targetAt(t) { return ms(t.created_at) + TARGET_MIN[t.severity] * 60000; }
  function overdue(t) { return isWaiting(t) && Date.now() > targetAt(t); }
  function what(t) { return (CATEGORY[t.category] || t.category) + " on " + t.affected_system; }
  function myName() { return pref("iw_name", ""); }
  function initials(n) { return n.split(/\s+/).filter(Boolean).slice(0, 2).map(function (w) { return w[0].toUpperCase(); }).join("") || "IH"; }

  function prio(sev) { return el("span", { class: "prio", dataset: { sev: sev }, title: "Priority " + sev.slice(1) }, [ico(SEV_ICON[sev]), sev]); }
  function status(s) { return el("span", { class: "status", dataset: { status: s }, text: STATUS[s] || s }); }
  function idn(v) {
    var name = v === "Verified" ? "shield-check" : v === "Failed" ? "shield-x" : "shield-question-mark";
    return el("span", { class: "idn", dataset: { v: v || "none" } }, [ico(name), v || "Not logged"]);
  }

  /** Response clock: { big, small, cls, frac } */
  function clock(t) {
    var now = Date.now(), target = TARGET_MIN[t.severity];
    if (isWaiting(t)) {
      var used = (now - ms(t.created_at)) / 60000, left = target - used;
      if (left < 0) return { big: "+" + dur(-left), small: "Past target", cls: "late", frac: 1 };
      return { big: dur(left), small: "to respond", cls: left < target * 0.25 ? "near" : "", frac: used / target };
    }
    if (isOpen(t)) {
      var took = t.first_response_at ? (ms(t.first_response_at) - ms(t.created_at)) / 60000 : 0;
      return { big: "Responded", small: "in " + dur(took), cls: "done", frac: 1 };
    }
    return { big: STATUS[t.status], small: when(t.updated_at), cls: "done", frac: 1 };
  }
  function ring(t) {
    var c = clock(t), C = 2 * Math.PI * 10.5;
    var s = svg("svg", { viewBox: "0 0 26 26", "aria-hidden": "true" });
    s.appendChild(svg("circle", { class: "track", cx: 13, cy: 13, r: 10.5, fill: "none", "stroke-width": 2.5 }));
    s.appendChild(svg("circle", { class: "arc", cx: 13, cy: 13, r: 10.5, fill: "none", "stroke-width": 2.5, "stroke-dasharray": C, "stroke-dashoffset": C * (1 - Math.min(1, Math.max(0.02, c.frac))) }));
    return el("span", { class: "ring " + c.cls }, [s, el("span", null, [el("b", { text: c.big }), el("small", { text: c.small })])]);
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

  // ---------- polling ----------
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
      if (newI.length) notify("radar", "Pattern detected. ", newI[0].title + ". Aggie now tells new callers Ironwatch is aware.", "View incident", "#/incidents");
      else if (newT.length) {
        var t = newT[0];
        notify(SEV_ICON[t.severity], "Aggie raised a " + t.severity + ". ", what(t) + " for " + t.caller_name + (t.organisation ? ", " + t.organisation : "") + ".", "Open ticket", "#/queue/" + encodeURIComponent(t.ticket_ref));
      }
    }).catch(function () {}).finally(function () {
      inFlight = false; live();
      if (again) { again = false; poll(); } else if (!paused) timer = setTimeout(poll, POLL_MS);
    });
  }
  function live() {
    var off = !paused && (!lastOk || Date.now() - lastOk > POLL_MS * 3);
    document.body.classList.toggle("offline", off);
    $("live").setAttribute("aria-pressed", String(paused));
    $("live-text").textContent = paused ? "Paused" : !lastOk ? "Connecting" : off ? "Reconnecting" : "Live";
    $("live").title = paused ? "Resume live updates (P)" : "Live, last checked " + (lastOk ? fTime.format(new Date(lastOk)) : "never") + ". Pause (P)";
  }
  function togglePause() { paused = !paused; live(); if (!paused) poll(); else clearTimeout(timer); }

  function chrome() {
    var open = state.tickets.filter(isOpen);
    var set = function (id, n, hot) { var c = $(id); c.textContent = n ? String(n) : ""; c.classList.toggle("hot", !!hot); };
    var waiting = open.filter(isWaiting);
    var failed = state.calls.filter(function (c) { return c.verification_status === "Failed"; }).length;
    set("n-queue", waiting.length || open.length, waiting.some(function (t) { return t.severity === "P1" || overdue(t); }));
    set("n-calls", failed, failed > 0);
    set("n-incidents", state.incidents.filter(function (i) { return i.status !== "resolved"; }).length);
    var name = myName() || (state.password_required ? state.signed_in_as : "") || "Incident handler";
    $("me-name").textContent = name; $("me-av").textContent = initials(name);
    $("aggie-line").textContent = state.calls.length ? "Last call " + when(state.calls[0].logged_at) : "Answering the incident line";
    document.title = (waiting.length ? "(" + waiting.length + ") " : "") + "Ironwatch";
  }

  var noticeTimer = null;
  function notify(icon, lead, text, action, href) {
    var n = $("notice");
    n.replaceChildren(ico(icon), el("p", null, [el("b", { text: lead }), text]),
      el("a", { class: "btn", href: href, text: action, onclick: function () { n.hidden = true; } }),
      el("button", { class: "icon-btn", type: "button", "aria-label": "Dismiss", onclick: function () { n.hidden = true; } }, [ico("x")]));
    n.hidden = false;
    clearTimeout(noticeTimer); noticeTimer = setTimeout(function () { n.hidden = true; }, 20000);
  }

  // ---------- routing ----------
  function parse() {
    var p = location.hash.replace(/^#\/?/, "").split("/");
    var v = p[0] || "queue";
    if (v === "tickets" || v === "overview") v = "queue";
    return { view: v, arg: p[1] ? decodeURIComponent(p[1]) : null };
  }
  var drawnView = null;
  function route(navigated) {
    if (!state) return;
    var r = parse();
    document.querySelectorAll("[data-nav]").forEach(function (a) { if (a.dataset.nav === r.view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
    $("top-title").textContent = { queue: "Queue", calls: "Calls", incidents: "Incidents" }[r.view] || "Queue";
    var y = window.scrollY;
    if (r.view === "calls") renderCalls();
    else if (r.view === "incidents") renderIncidents();
    else renderQueue();
    if (navigated && drawnView !== r.view) window.scrollTo(0, 0); else window.scrollTo(0, y);
    drawnView = r.view;
    if (r.view === "queue" && r.arg) { ui.cursor = r.arg; fresh.delete(r.arg); openDrawer(r.arg, navigated); }
    else closeDrawer();
  }
  window.addEventListener("hashchange", function () { route(true); });
  function go(h) { if (location.hash !== h) location.hash = h; else route(true); }

  // ---------- queue ----------
  function median(a) { if (!a.length) return null; a = a.slice().sort(function (x, y) { return x - y; }); var m = a.length >> 1; return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2; }

  function shift() {
    var open = state.tickets.filter(isOpen), waiting = open.filter(isWaiting), late = open.filter(overdue);
    var oldest = waiting.length ? Math.max.apply(null, waiting.map(function (t) { return (Date.now() - ms(t.created_at)) / 60000; })) : 0;
    var resp = state.tickets.filter(function (t) { return t.first_response_at && Date.now() - ms(t.created_at) < 864e5; }).map(function (t) { return (ms(t.first_response_at) - ms(t.created_at)) / 60000; });
    var med = median(resp);
    var bySev = SEV.map(function (s) { var n = open.filter(function (t) { return t.severity === s; }).length; return n ? n + " " + s : null; }).filter(Boolean).join(", ");
    function metric(icon, k, v, unit, s, alarm) {
      return el("div", { class: "metric" + (alarm ? " alarm" : "") }, [el("div", { class: "metric-k" }, [ico(icon), k]), el("div", { class: "metric-v" }, [v, unit ? el("small", { text: unit }) : null]), el("div", { class: "metric-s", text: s })]);
    }
    return el("section", { class: "shift", "aria-label": "Shift at a glance" }, [
      metric("inbox", "Waiting for a handler", String(waiting.length), "", waiting.length ? "Longest has waited " + dur(oldest) : "Nobody is waiting"),
      metric("timer", "Past response target", String(late.length), "", late.length ? "Respond to these first" : "Every ticket inside target", late.length > 0),
      metric("activity", "Open tickets", String(open.length), "", bySev || "Nothing open"),
      med === null ? metric("clock", "Median first response", "None", "", "No responses in the last 24 hours")
        : metric("clock", "Median first response", med < 60 ? String(Math.round(med)) : (med / 60).toFixed(1), med < 60 ? "min" : "h", "Across " + resp.length + " " + (resp.length === 1 ? "ticket" : "tickets") + " in 24 hours"),
    ]);
  }

  function outbreaks() {
    return state.incidents.filter(function (i) { return i.auto_detected && i.status !== "resolved"; }).map(function (i) {
      return el("section", { class: "outbreak" }, [
        el("span", { class: "outbreak-ico" }, [ico("radar")]),
        el("div", null, [el("b", { text: i.title }), el("p", { text: i.linked_tickets.length + " similar reports in under an hour, so the desk opened " + i.incident_ref + ". Aggie is telling new callers Ironwatch is aware." })]),
        el("a", { class: "btn", href: "#/incidents" }, [ico("radar"), "View incident"]),
      ]);
    });
  }

  function watch() {
    var now = Date.now(), span = RANGES[ui.range] * 60000;
    var end = now + span * 0.06, start = end - span, total = end - start;
    var x = function (t) { return ((t - start) / total) * 100; };
    var shown = state.tickets.filter(function (t) { return isOpen(t) || ms(t.updated_at) > start; });
    var r = parse().arg;
    var step = ui.range === "1h" ? 10 : ui.range === "6h" ? 60 : 180, ticks = [];
    for (var tt = Math.ceil(start / (step * 6e4)) * step * 6e4; tt < end; tt += step * 6e4) if (Math.abs(x(tt) - x(now)) > 4) ticks.push(tt);
    var grid = function () { return ticks.map(function (tt) { return el("i", { class: "tl-grid", style: "left:" + x(tt) + "%" }); }); };

    var cells = [];
    var spans = state.incidents.map(function (i) {
      var ts = state.tickets.filter(function (t) { return t.linked_incident_ref === i.incident_ref; });
      if (!ts.length) return null;
      var s0 = Math.min.apply(null, ts.map(function (t) { return ms(t.created_at); }));
      var e0 = i.status === "resolved" ? ms(i.resolved_at || ts[0].updated_at) : now;
      if (e0 < start) return null;
      var l = Math.max(0, x(s0));
      return el("button", { type: "button", class: "inc-span" + (i.status === "resolved" ? " resolved" : ""), style: "left:" + l + "%;width:" + Math.max(2, x(e0) - l) + "%", title: i.incident_ref + ": " + i.title, text: i.incident_ref, onclick: function () { go("#/incidents"); } });
    }).filter(Boolean);
    cells.push(el("span", { class: "tl-lab", title: "Incidents" }, [ico("radar")]));
    cells.push(el("div", { class: "tl-lane first", style: "height:26px" }, grid().concat(spans)));

    SEV.forEach(function (s) {
      var ts = shown.filter(function (t) { return t.severity === s; }).sort(function (a, b) { return a.created_at.localeCompare(b.created_at); });
      var rowsEnd = [], parts = [];
      ts.forEach(function (t) {
        var s0 = ms(t.created_at), e0 = isOpen(t) ? now : ms(t.updated_at);
        var l = Math.max(0, x(s0)), w = Math.max(0.5, Math.min(100, x(e0)) - l);
        var short = w < 6 && l > 9;
        var row = 0; while (rowsEnd[row] !== undefined && rowsEnd[row] > (short ? l - 8 : l) - 0.4) row++;
        rowsEnd[row] = l + Math.max(w, 6);
        var top = 5 + row * 24;
        parts.push(el("button", { type: "button", class: "bar" + (isWaiting(t) ? " waiting" : "") + (isOpen(t) ? "" : " done") + (x(s0) < 0 ? " cut" : "") + (r === t.ticket_ref ? " sel" : ""),
          dataset: { sev: s }, style: "left:" + l + "%;width:" + w + "%;top:" + top + "px", text: short ? "" : t.ticket_ref,
          title: t.ticket_ref + ", " + what(t) + ", raised " + when(t.created_at), "aria-label": t.ticket_ref + ", " + what(t),
          onclick: function () { go("#/queue/" + encodeURIComponent(t.ticket_ref)); } }));
        if (short) parts.push(el("span", { class: "bar-tag", style: "left:" + l + "%;top:" + top + "px", text: t.ticket_ref }));
        if (isWaiting(t)) { var tx = x(targetAt(t)); if (tx > 0 && tx <= 100) parts.push(el("i", { class: "tgt", dataset: { sev: s }, style: "left:" + tx + "%;top:" + top + "px" })); }
      });
      var h = Math.max(1, rowsEnd.length) * 24 + 10;
      cells.push(el("span", { class: "tl-lab", dataset: { sev: s }, style: "height:" + h + "px" }, [ico(SEV_ICON[s]), el("span", { text: s })]));
      cells.push(el("div", { class: "tl-lane", style: "height:" + h + "px" }, grid().concat(parts)));
    });
    cells.push(el("div", { class: "tl-axis" }, ticks.map(function (tt) { return el("span", { style: "left:" + x(tt) + "%", text: fTime.format(new Date(tt)) }); })));
    var tl = el("div", { class: "tl" }, cells);
    var lab = window.matchMedia("(max-width: 720px)").matches ? 26 : 44;
    tl.append(el("i", { class: "now", style: "left:calc(" + lab + "px + (100% - " + lab + "px) * " + (x(now) / 100) + ")" }, [el("span", { text: fTime.format(new Date(now)) })]));

    return el("section", { class: "watch", "aria-label": "Watch timeline" }, [
      el("div", { class: "watch-head" }, [el("h2", { text: "Watch" }), el("p", { text: "Every ticket against its response target" }),
        el("div", { class: "seg", role: "group", "aria-label": "Time shown" }, Object.keys(RANGES).map(function (k) {
          return el("button", { type: "button", "aria-pressed": String(ui.range === k), text: k, onclick: function () { ui.range = k; setPref("iw_range", k); renderQueue(); } });
        }))]),
      tl,
      el("div", { class: "watch-key" }, [
        el("span", null, [el("i", { class: "k-wait" }), "Waiting for a handler"]), el("span", null, [el("i", { class: "k-work" }), "Being worked"]),
        el("span", null, [el("i", { class: "k-tgt" }), "Response target"]), el("span", { text: "Targets: P1 15 min, P2 1 hour, P3 4 hours, P4 8 hours" }),
      ]),
    ]);
  }

  function rows() {
    var q = ui.q.trim().toLowerCase();
    var list = state.tickets.filter(function (t) {
      if (q) return (t.ticket_ref + " " + t.caller_name + " " + (t.organisation || "") + " " + t.affected_system + " " + (CATEGORY[t.category] || "")).toLowerCase().indexOf(q) !== -1;
      if (ui.tab === "waiting") return isWaiting(t);
      if (ui.tab === "worked") return isOpen(t) && !isWaiting(t);
      if (ui.tab === "closed") return !isOpen(t);
      return true;
    });
    return list.sort(function (a, b) {
      if (isOpen(a) !== isOpen(b)) return isOpen(a) ? -1 : 1;
      if (!isOpen(a)) return b.updated_at.localeCompare(a.updated_at);
      return (overdue(b) - overdue(a)) || (isWaiting(b) - isWaiting(a)) || SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.created_at.localeCompare(b.created_at);
    });
  }

  function queueList() {
    var list = rows(), r = parse().arg;
    var incs = {}; state.incidents.forEach(function (i) { incs[i.incident_ref] = i; });
    var body = list.length ? list.map(function (t) {
      var inc = t.linked_incident_ref && incs[t.linked_incident_ref];
      return el("a", { class: "row" + (isOpen(t) ? "" : " done") + (ui.cursor === t.ticket_ref && r !== t.ticket_ref ? " cursor" : ""), href: "#/queue/" + encodeURIComponent(t.ticket_ref), "aria-current": r === t.ticket_ref ? "true" : null, dataset: { ref: t.ticket_ref } }, [
        prio(t.severity),
        el("div", { class: "row-t" }, [
          el("b", null, [what(t), fresh.has(t.ticket_ref) ? el("span", { class: "fresh", text: "New" }) : null]),
          el("span", null, [el("span", { class: "ref", text: t.ticket_ref }), el("em", { text: t.caller_name + (t.organisation ? ", " + t.organisation : "") }), inc ? el("em", { style: "color:var(--p2)", text: "Part of " + inc.incident_ref }) : null]),
        ]),
        el("span", { class: "c-id" }, [idn(t.verification_status)]),
        el("span", { class: "c-status" }, [status(t.status)]),
        ring(t),
        el("span", { class: "row-when", text: ago(t.created_at), title: when(t.created_at) }),
      ]);
    }) : [el("div", { class: "empty" }, [ico("inbox"), el("b", { text: ui.q ? "Nothing matches “" + ui.q + "”" : ui.tab === "waiting" ? "Nobody is waiting" : "No tickets here" }),
      ui.q ? "Try a reference, a caller's name or a system." : ui.tab === "waiting" ? "Every open ticket has a handler. New tickets from Aggie land here first." : "Pick another tab to see more."])];
    return el("section", { class: "list", id: "qlist" }, [el("div", { class: "cols" }, [el("span", { text: "Priority" }), el("span", { text: "Ticket" }), el("span", { class: "c-id", text: "Identity" }), el("span", { class: "c-status", text: "Status" }), el("span", { text: "Response" }), el("span", { text: "Raised" })])].concat(body));
  }

  function tabs() {
    var c = { waiting: 0, worked: 0, closed: 0, all: state.tickets.length };
    state.tickets.forEach(function (t) { if (isWaiting(t)) c.waiting++; else if (isOpen(t)) c.worked++; else c.closed++; });
    var names = [["waiting", "Needs a handler"], ["worked", "Being worked"], ["closed", "Closed"], ["all", "All"]];
    return el("div", { class: "qhead" }, [
      el("div", { class: "tabs", role: "group", "aria-label": "Show" }, names.map(function (n) {
        return el("button", { type: "button", "aria-pressed": String(!ui.q && ui.tab === n[0]), onclick: function () { ui.tab = n[0]; ui.q = ""; $("find").value = ""; ui.cursor = null; renderQueue(); } }, [n[1], el("b", { text: String(c[n[0]]) })]);
      })),
      el("span", { class: "hint" }, [el("kbd", { text: "J" }), el("kbd", { text: "K" }), " to move, ", el("kbd", { text: "Enter" }), " to open"]),
    ]);
  }

  function feed() {
    var items = state.activity.slice(0, 8).map(function (e) {
      return el("li", { class: "k-" + e.kind }, [el("span", null, [
        e.ticket_ref ? el("a", { class: "ref", href: "#/queue/" + encodeURIComponent(e.ticket_ref), text: e.ticket_ref }) : null,
        el("span", { text: e.text }), e.kind === "note" || e.kind === "status" ? el("span", { class: "who", text: "  " + e.by }) : null,
      ]), el("time", { text: when(e.at) })]);
    });
    return el("section", { class: "feed" }, [el("div", { class: "sec-h" }, [ico("history"), "Recent activity"]), items.length ? el("ol", { class: "steps" }, items) : el("p", { class: "faint", text: "Nothing yet this shift." })]);
  }

  function renderQueue() {
    if (!ui.cursor) { var first = rows()[0]; ui.cursor = first ? first.ticket_ref : null; }
    $("main").replaceChildren.apply($("main"), [shift()].concat(outbreaks(), [watch(), tabs(), queueList(), feed()]));
  }

  // ---------- ticket drawer ----------
  var NEXT = {
    new: [["in_progress", "Start work", "s", "play", "primary"], ["escalated", "Escalate", "e", "chevrons-up", "danger"], ["resolved", "Resolve", "r", "circle-check"]],
    triaged: [["in_progress", "Start work", "s", "play", "primary"], ["escalated", "Escalate", "e", "chevrons-up", "danger"], ["resolved", "Resolve", "r", "circle-check"]],
    escalated: [["in_progress", "Start work", "s", "play", "primary"], ["resolved", "Resolve", "r", "circle-check"]],
    in_progress: [["resolved", "Resolve", "r", "circle-check", "primary"], ["escalated", "Escalate", "e", "chevrons-up", "danger"]],
    resolved: [["closed", "Close ticket", "c", "archive", "primary"], ["in_progress", "Reopen", "o", "rotate-ccw"]],
    closed: [["in_progress", "Reopen", "o", "rotate-ccw", "primary"]],
  };
  var drafts = {}, drawerRef = null;

  function openDrawer(ref, navigated) {
    var d = $("drawer");
    var first = drawerRef !== ref;
    $("scrim").hidden = false; d.hidden = false;
    if (first) { d.replaceChildren(el("div", { class: "d-top" }, [el("span", { class: "ref", text: ref }), el("span", { class: "faint", text: "Opening" })])); d.scrollTop = 0; }
    drawerRef = ref;
    api("/board/api/tickets/" + encodeURIComponent(ref)).then(function (data) {
      if (parse().arg !== ref) return;
      var focused = document.activeElement && document.activeElement.id === "note-text";
      var top = d.scrollTop;
      d.replaceChildren.apply(d, ticket(data));
      d.scrollTop = top;
      if (focused) $("note-text").focus();
      else if (navigated && first) d.querySelector(".d-top .icon-btn").focus({ preventScroll: true });
    }).catch(function (e) {
      d.replaceChildren(el("div", { class: "d-top" }, [el("span", { class: "ref", text: ref }), closeBtn()]), el("div", { class: "empty" }, [ico("circle-alert"), el("b", { text: "Couldn't open " + ref }), e.message]));
    });
  }
  function closeDrawer() { $("scrim").hidden = true; $("drawer").hidden = true; drawerRef = null; }
  function closeBtn() { return el("button", { class: "icon-btn", type: "button", "aria-label": "Close ticket (Esc)", title: "Close (Esc)", onclick: function () { go("#/queue"); } }, [ico("x")]); }
  $("scrim").addEventListener("click", function () { go("#/queue"); });

  function save(ref, payload, msg) {
    msg.className = "msg"; msg.textContent = "Saving";
    return post("/board/api/tickets/" + encodeURIComponent(ref), payload)
      .then(function () { msg.textContent = payload.status ? "Moved to " + STATUS[payload.status].toLowerCase() : "Note added"; poll(); })
      .catch(function (e) { msg.className = "msg err"; msg.textContent = e.message; throw e; });
  }

  function ticket(d) {
    var t = d.ticket, calls = d.calls || [], inc = d.incident, c = clock(t), call = calls[0];
    var msg = el("span", { class: "msg", role: "status" });
    var acts = (NEXT[t.status] || []).map(function (a) {
      return el("button", { type: "button", class: "btn" + (a[4] === "primary" ? " btn-primary" : a[4] === "danger" ? " btn-danger" : ""), dataset: { key: a[2] },
        onclick: function (ev) { var b = ev.currentTarget; b.disabled = true; save(t.ticket_ref, { status: a[0] }, msg).catch(function () { b.disabled = false; }); } },
        [ico(a[3]), a[1], el("kbd", { text: a[2].toUpperCase() })]);
    });

    var report = el("section", { class: "sec" }, [el("div", { class: "sec-h" }, [ico("file-text"), "What was reported"]),
      el("p", { class: "prose", text: t.description }),
      el("p", { class: "prose dim", text: t.containment_actions_taken && t.containment_actions_taken.length ? "Already done by the caller: " + t.containment_actions_taken.join("; ") + "." : "The caller hadn't done anything to contain it." }),
      inc ? el("div", { class: "linked" }, [ico("radar"), el("span", null, [el("b", { text: inc.incident_ref + " " }), el("span", { class: "dim", text: inc.title })]), el("a", { href: "#/incidents", text: "View incident" })]) : null,
    ]);

    var aggie = el("section", { class: "sec" }, [el("div", { class: "sec-h" }, [ico("headset"), "Aggie's call", call ? el("span", { class: "aside" }, [idn(call.verification_status), el("span", { text: when(call.logged_at) })]) : null])].concat(
      calls.length ? calls.map(function (cl) {
        return el("div", { class: "aggie" }, [el("span", { class: "agent-av" }, [ico("headset")]), el("div", null, [
          el("p", { class: "prose", text: cl.summary }),
          cl.advice_given ? el("div", { class: "note-box" }, [el("b", null, [ico("message-square-text"), "Advice Aggie gave"]), cl.advice_given]) : null,
          cl.notes ? el("div", { class: "note-box flag" }, [el("b", null, [ico("flag"), "Flagged for you"]), cl.notes]) : null,
        ])]);
      }) : [el("p", { class: "faint", text: "Aggie didn't log a call for this ticket." })]));

    var facts = el("dl", { class: "facts" }, [
      ["Caller", t.caller_name + (d.customer && d.customer.role ? ", " + d.customer.role : "")], ["Organisation", t.organisation || "Unknown"],
      ["Phone", t.caller_phone || "Not given"], ["Client tier", d.customer && d.customer.tier ? d.customer.tier[0].toUpperCase() + d.customer.tier.slice(1) : "Not on file"],
      ["Discovered", t.time_detected ? when(t.time_detected) : "Unknown"], ["Raised", when(t.created_at)],
      ["Assigned to", t.assigned_team], ["Response target", dur(TARGET_MIN[t.severity])],
    ].map(function (f) { return el("div", null, [el("dt", { text: f[0] }), el("dd", { text: f[1] })]); }));

    var steps = el("ol", { class: "steps" }, [el("li", { class: "k-raised" }, [el("span", null, ["Raised by Aggie and assigned to " + t.assigned_team]), el("time", { text: when(t.created_at) })])]
      .concat((t.notes || []).map(function (n) {
        return el("li", { class: n.kind === "status" ? "k-status" : "k-note" }, [el("span", null, [n.text, el("span", { class: "who", text: "  " + n.author })]), el("time", { text: when(n.at) })]);
      })));
    var ta = el("textarea", { id: "note-text", placeholder: "Add a note: what you did, found or told the client", "aria-label": "Note" });
    ta.value = drafts[t.ticket_ref] || "";
    ta.addEventListener("input", function () { drafts[t.ticket_ref] = ta.value; });
    var nmsg = el("span", { class: "msg", role: "status" });
    var nb = el("button", { class: "btn btn-primary", type: "submit" }, [ico("pen-line"), "Add note"]);
    var form = el("form", { class: "compose", onsubmit: function (e) {
      e.preventDefault();
      if (!ta.value.trim()) { nmsg.className = "msg err"; nmsg.textContent = "Write the note first."; ta.focus(); return; }
      nb.disabled = true;
      save(t.ticket_ref, { note: ta.value.trim() }, nmsg).then(function () { ta.value = ""; drafts[t.ticket_ref] = ""; }).catch(function () {}).finally(function () { nb.disabled = false; });
    } }, [ta, el("div", { class: "compose-bar" }, [nmsg, nb])]);

    return [
      el("div", { class: "d-top" }, [prio(t.severity), el("span", { class: "ref", text: t.ticket_ref }), status(t.status), closeBtn()]),
      el("div", { class: "d-hero" }, [
        el("div", null, [el("h2", { text: what(t) }), el("p", { text: t.caller_name + (t.organisation ? ", " + t.organisation : "") })]),
        el("div", { class: "d-clock" }, [el("b", { class: c.cls === "done" ? "" : c.cls, text: c.big }), el("small", { text: c.small })]),
      ]),
      el("div", { class: "d-acts" }, acts.concat([msg])),
      el("div", { class: "d-body" }, [report, aggie,
        el("section", { class: "sec" }, [el("div", { class: "sec-h" }, [ico("user"), "Details"]), facts]),
        el("section", { class: "sec" }, [el("div", { class: "sec-h" }, [ico("history"), "Timeline"]), steps, form]),
      ]),
    ];
  }

  // ---------- calls ----------
  function renderCalls() {
    var list = state.calls.filter(function (c) { return ui.calls === "all" || c.verification_status !== "Verified"; });
    var head = el("div", { class: "page-head" }, [
      el("div", null, [el("h2", { text: "Calls" }), el("p", { text: "Every call Aggie handled, newest first, with the identity check she ran." })]),
      el("div", { class: "seg", role: "group", "aria-label": "Which calls" }, [["all", "All calls"], ["flagged", "Failed or unverified"]].map(function (o) {
        return el("button", { type: "button", "aria-pressed": String(ui.calls === o[0]), text: o[1], onclick: function () { ui.calls = o[0]; renderCalls(); } });
      })),
    ]);
    var body = list.length ? list.map(function (c) {
      return el("div", { class: "row" + (c.verification_status === "Failed" ? " failed" : "") }, [
        el("span", { class: "row-time", text: when(c.logged_at) }),
        el("div", null, [el("b", { text: c.caller_name || "Unknown caller" }), c.organisation ? el("small", { text: c.organisation }) : null]),
        el("span", { class: "c-idn" }, [idn(c.verification_status)]),
        el("span", { class: "c-reason dim", text: REASON[c.call_reason] || c.call_reason }),
        el("span", { class: "c-ticket" }, [c.ticket_ref ? el("a", { class: "ref", href: "#/queue/" + encodeURIComponent(c.ticket_ref), text: c.ticket_ref }) : el("span", { class: "faint", text: "None" })]),
        el("div", { class: "sum" }, [c.summary, c.notes ? el("div", { class: "note-box flag" }, [el("b", null, [ico("flag"), "Flag"]), c.notes]) : null]),
      ]);
    }) : [el("div", { class: "empty" }, [ico("phone"), el("b", { text: "No calls to show" }), ui.calls === "all" ? "Each call Aggie handles appears here when she hands over." : "Every logged caller passed the identity check."])];
    $("main").replaceChildren(head, el("section", { class: "list calls" }, [el("div", { class: "cols" }, [el("span", { text: "Time" }), el("span", { text: "Caller" }), el("span", { text: "Identity" }), el("span", { class: "c-reason", text: "Reason" }), el("span", { class: "c-ticket", text: "Ticket" }), el("span", { text: "Aggie's summary" })])].concat(body)));
  }

  // ---------- incidents ----------
  function renderIncidents() {
    var list = state.incidents.slice().sort(function (a, b) {
      var ar = a.status === "resolved", br = b.status === "resolved";
      return ar !== br ? (ar ? 1 : -1) : b.started_at.localeCompare(a.started_at);
    });
    var head = el("div", { class: "page-head" }, [el("div", null, [el("h2", { text: "Incidents" }),
      el("p", { text: "Problems affecting several clients at once. When a caller's report matches one, Aggie tells them Ironwatch is already on it and links their ticket. Three similar reports within an hour open a new incident automatically." })])]);
    var cards = list.map(function (i) {
      var resolved = i.status === "resolved", at = INC_STEPS.indexOf(i.status);
      var msg = el("span", { class: "msg", role: "status" });
      var btn = el("button", { type: "button", class: "btn" + (resolved ? "" : " btn-primary") }, [ico(resolved ? "rotate-ccw" : "circle-check"), resolved ? "Reopen" : "Mark resolved"]);
      btn.addEventListener("click", function () {
        btn.disabled = true; msg.className = "msg"; msg.textContent = "Saving";
        post("/board/api/incidents/" + encodeURIComponent(i.incident_ref), { status: resolved ? "investigating" : "resolved" })
          .then(function () { msg.textContent = resolved ? "Reopened" : "Resolved"; poll(); })
          .catch(function (e) { msg.className = "msg err"; msg.textContent = e.message; btn.disabled = false; });
      });
      return el("article", { class: "inc" + (resolved ? " is-resolved" : i.auto_detected ? " hot" : "") }, [
        el("div", null, [
          el("div", { class: "inc-meta" }, [el("span", { class: "ref", text: i.incident_ref }), i.auto_detected ? el("span", { class: "tag" }, [ico("radar"), "Detected by the desk"]) : null,
            el("span", { text: (i.auto_detected ? "Detected " : "Opened ") + when(i.started_at) + (resolved && i.resolved_at ? ", resolved " + when(i.resolved_at) : "") })]),
          el("h3", { text: i.title }),
          el("div", { class: "chips" }, i.affected_systems.map(function (s) { return el("span", { class: "chip", text: s }); })),
          el("div", { class: "note-box" }, [el("b", null, [ico("headset"), "What Aggie tells callers"]), i.caller_guidance]),
        ]),
        el("div", { class: "inc-side" }, [
          el("ol", { class: "track", "aria-label": "Status: " + (INC_STATUS[i.status] || i.status) }, INC_STEPS.map(function (s, n) { return el("li", { class: n <= at ? "on" : null, text: INC_STATUS[s] }); })),
          el("span", { class: "lbl", text: i.linked_tickets.length ? i.linked_tickets.length + " linked " + (i.linked_tickets.length === 1 ? "ticket" : "tickets") : "No linked tickets yet" }),
          i.linked_tickets.length ? el("div", { class: "chips", style: "margin:0" }, i.linked_tickets.map(function (r) { return el("a", { class: "chip", href: "#/queue/" + encodeURIComponent(r), text: r }); })) : null,
          el("div", null, [btn, " ", msg]),
        ]),
      ]);
    });
    $("main").replaceChildren(head, cards.length ? el("div", { class: "incs" }, cards) : el("div", { class: "empty" }, [ico("radar"), el("b", { text: "No incidents" }), "Incidents appear here when they're opened or detected."]));
  }

  // ---------- search, name, shortcuts ----------
  $("find").addEventListener("input", function (e) {
    ui.q = e.target.value;
    if (parse().view !== "queue") { go("#/queue"); return; }
    var l = $("qlist"); if (l) { l.replaceWith(queueList()); var h = document.querySelector(".qhead"); if (h) h.replaceWith(tabs()); }
  });
  $("me").addEventListener("click", function () { $("name-input").value = myName(); $("name-modal").showModal(); $("name-input").select(); });
  $("name-modal").addEventListener("close", function () { if ($("name-modal").returnValue === "save") { setPref("iw_name", $("name-input").value.trim().slice(0, 40)); if (state) chrome(); } });
  $("keys-btn").addEventListener("click", function () { $("keys-modal").showModal(); });
  $("live").addEventListener("click", togglePause);

  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    var tag = (e.target.tagName || "").toLowerCase();
    if (document.querySelector("dialog[open]")) return;
    if (tag === "input" || tag === "textarea" || tag === "select") { if (e.key === "Escape") e.target.blur(); return; }
    var k = e.key.toLowerCase(), r = parse();
    if (k === "?") { e.preventDefault(); $("keys-modal").showModal(); return; }
    if (k === "/") { e.preventDefault(); $("find").focus(); return; }
    if (k === "p") { togglePause(); return; }
    if (k === "1") return go("#/queue");
    if (k === "2") return go("#/calls");
    if (k === "3") return go("#/incidents");
    if (r.view !== "queue") return;
    if (e.key === "Escape" && r.arg) { go("#/queue"); return; }
    if (k === "j" || k === "k" || ((e.key === "ArrowDown" || e.key === "ArrowUp") && r.arg)) {
      e.preventDefault();
      var order = rows().map(function (t) { return t.ticket_ref; }); if (!order.length) return;
      var i = order.indexOf(ui.cursor);
      i = (k === "j" || e.key === "ArrowDown") ? Math.min(order.length - 1, i + 1) : Math.max(0, i - 1);
      ui.cursor = order[i];
      if (r.arg) go("#/queue/" + encodeURIComponent(ui.cursor));
      else { $("qlist").replaceWith(queueList()); var row = document.querySelector('.row[data-ref="' + ui.cursor + '"]'); if (row) row.scrollIntoView({ block: "nearest" }); }
      return;
    }
    if (e.key === "Enter" && !r.arg && ui.cursor) { go("#/queue/" + encodeURIComponent(ui.cursor)); return; }
    if (r.arg) {
      if (k === "n") { e.preventDefault(); var ta = $("note-text"); if (ta) ta.focus(); return; }
      var b = document.querySelector('.d-acts .btn[data-key="' + k + '"]');
      if (b && !b.disabled) b.click();
    }
  });

  // Clocks run on their own: refresh the queue page every 20 seconds.
  setInterval(function () {
    live();
    if (!state || paused || parse().view !== "queue") return;
    if (document.activeElement && document.activeElement.id === "find") return;
    var y = window.scrollY; renderQueue(); window.scrollTo(0, y);
  }, 20000);

  if (!location.hash) history.replaceState(null, "", "#/queue");
  poll();
})();
