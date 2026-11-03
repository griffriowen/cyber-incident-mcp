"use strict";
// Ironwatch duty desk. Polls /board/api/state and redraws only what changed.
// Layout: watch board (timeline by priority) over a ranked queue and a detail pane.
// All server data is inserted with textContent, never as HTML.

(function () {
  var POLL_MS = 3000;
  var TARGET_MIN = { P1: 15, P2: 60, P3: 240, P4: 480 };
  var SEV = ["P1", "P2", "P3", "P4"];
  var SEV_ORDER = { P1: 0, P2: 1, P3: 2, P4: 3 };
  var OPEN = ["new", "triaged", "in_progress", "escalated"];
  var CATEGORY = {
    ransomware: "Ransomware", phishing: "Phishing", account_compromise: "Account compromise",
    malware: "Malware", data_breach: "Data breach", ddos: "DDoS attack", lost_device: "Lost device", other: "Other incident",
  };
  var STATUS = { new: "New", triaged: "Triaged", in_progress: "In progress", escalated: "Escalated", resolved: "Resolved", closed: "Closed" };
  var REASON = { new_incident: "New incident", existing_ticket: "Chasing a ticket", failed_verification: "Failed verification", other: "General enquiry" };
  var INC_STATUS = { investigating: "Investigating", identified: "Identified", monitoring: "Monitoring", resolved: "Resolved" };
  var RANGES = { "1h": 60, "6h": 360, "24h": 1440 };

  var state = null, lastOk = 0, paused = false;
  var seenTickets = null, seenIncidents = null, freshRefs = new Set();
  var ui = { q: "", show: "open", range: pref("iw_range", "6h"), cursor: null, callFilter: "all" };
  var mounted = null;

  // ---------- helpers ----------
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "text") n.textContent = v;
      else if (k === "dataset") Object.assign(n.dataset, v);
      else if (k === "style") n.style.cssText = v;
      else if (k.slice(0, 2) === "on") n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    });
    (kids || []).forEach(function (c) { if (c !== null && c !== undefined && c !== false) n.append(c); });
    return n;
  }
  function pref(k, d) { try { return localStorage.getItem(k) || d; } catch (e) { return d; } }
  function setPref(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  var TZ = "Europe/London";
  var fTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: TZ });
  var fDay = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", timeZone: TZ });
  function ms(iso) { return new Date(iso).getTime(); }
  function when(iso) {
    if (!iso) return "Unknown";
    var d = new Date(iso);
    if (isNaN(d)) return iso;
    return new Date().toDateString() === d.toDateString() ? fTime.format(d) : fDay.format(d) + " " + fTime.format(d);
  }
  function dur(m) {
    m = Math.max(0, Math.round(m));
    if (m < 60) return m + "m";
    var h = Math.floor(m / 60);
    if (h < 48) return h + "h " + String(m % 60).padStart(2, "0") + "m";
    return Math.floor(h / 24) + "d";
  }
  function mins(a, b) { return (b - a) / 60000; }
  function isOpen(t) { return OPEN.indexOf(t.status) !== -1; }
  function isWaiting(t) { return isOpen(t) && !t.first_response_at; }
  function targetAt(t) { return ms(t.created_at) + (TARGET_MIN[t.severity] || 480) * 60000; }
  function overdue(t) { return isWaiting(t) && Date.now() > targetAt(t); }
  function what(t) { return (CATEGORY[t.category] || t.category) + " on " + t.affected_system; }
  function pm(sev) { return el("span", { class: "pm", dataset: { sev: sev }, text: sev, title: "Priority " + sev.slice(1) }); }
  function statusTag(s) { return el("span", { class: "status", dataset: { status: s }, text: STATUS[s] || s }); }
  function check(v) { return el("span", { class: "check", dataset: { v: v || "none" }, text: v ? v : "Not logged" }); }
  function initials(n) { return n.split(/\s+/).filter(Boolean).slice(0, 2).map(function (w) { return w[0].toUpperCase(); }).join("") || "IH"; }
  function myName() { return pref("iw_name", ""); }

  /** The response clock for a ticket: [big text, small text, class]. */
  function clock(t) {
    var now = Date.now();
    if (isWaiting(t)) {
      var left = mins(now, targetAt(t));
      if (left < 0) return ["+" + dur(-left), "over target", "late"];
      return [dur(left), "left to respond", left < TARGET_MIN[t.severity] * 0.25 ? "near" : ""];
    }
    if (isOpen(t)) return [dur(mins(ms(t.created_at), now)), "open, being worked", ""];
    return [STATUS[t.status], when(t.updated_at), ""];
  }

  function api(path, opts) {
    opts = Object.assign({ credentials: "same-origin", cache: "no-store" }, opts || {});
    if (myName()) opts.headers = Object.assign({}, opts.headers || {}, { "X-Board-Name": myName() });
    return fetch(path, opts).then(function (r) {
      if (r.status === 401) { location.href = "/board"; throw new Error("Signed out"); }
      return r.json().then(function (d) { if (!r.ok) throw new Error(d.message || "The desk didn't accept that."); return d; });
    });
  }

  // ---------- polling ----------
  var timer = null, inFlight = false, again = false;
  function poll() {
    if (paused) return;
    if (inFlight) { again = true; return; }
    inFlight = true; clearTimeout(timer);
    api("/board/api/state").then(function (data) {
      lastOk = Date.now();
      var changed = !state || data.version !== state.version;
      var newT = seenTickets ? data.tickets.filter(function (t) { return !seenTickets.has(t.ticket_ref); }) : [];
      var newI = seenIncidents ? data.incidents.filter(function (i) { return !seenIncidents.has(i.incident_ref); }) : [];
      seenTickets = new Set(data.tickets.map(function (t) { return t.ticket_ref; }));
      seenIncidents = new Set(data.incidents.map(function (i) { return i.incident_ref; }));
      newT.forEach(function (t) { freshRefs.add(t.ticket_ref); });
      state = data;
      chrome();
      if (changed) route(false);
      if (newI.length) announce(newI[0], "incident");
      else if (newT.length) announce(newT[0], "ticket");
    }).catch(function () {}).finally(function () {
      inFlight = false; live();
      if (again) { again = false; poll(); } else if (!paused) timer = setTimeout(poll, POLL_MS);
    });
  }

  function live() {
    var off = !paused && (!lastOk || Date.now() - lastOk > POLL_MS * 3);
    document.body.classList.toggle("offline", off);
    $("live").setAttribute("aria-pressed", String(paused));
    $("live-text").textContent = paused ? "Paused" : !lastOk ? "Connecting" : off ? "Reconnecting" : "Live " + fTime.format(new Date(lastOk));
  }
  function togglePause() {
    paused = !paused; live();
    if (!paused) poll(); else clearTimeout(timer);
  }

  function chrome() {
    var open = state.tickets.filter(isOpen);
    var setN = function (id, n, hot) { var c = $(id); c.textContent = n ? String(n) : ""; c.classList.toggle("hot", !!hot); };
    setN("n-queue", open.length, open.some(overdue) || open.some(function (t) { return t.severity === "P1" && isWaiting(t); }));
    setN("n-calls", state.calls.filter(function (c) { return c.verification_status !== "Verified"; }).length);
    setN("n-incidents", state.incidents.filter(function (i) { return i.status !== "resolved"; }).length, state.incidents.some(function (i) { return i.auto_detected && i.status !== "resolved"; }));
    var name = myName() || (state.password_required ? state.signed_in_as : "") || "Incident handler";
    $("handler-name").textContent = name;
    $("handler-initials").textContent = initials(name);
    var waiting = open.filter(isWaiting).length;
    document.title = (waiting ? "(" + waiting + ") " : "") + "Ironwatch duty desk";
  }

  // ---------- arrival strip ----------
  var stripTimer = null;
  function announce(x, kind) {
    var strip = $("arrival");
    var link, text;
    if (kind === "incident") {
      text = "Pattern detected: " + x.title + ". Aggie now tells new callers Ironwatch is aware. ";
      link = el("a", { href: "#/incidents", text: "See " + x.incident_ref });
    } else {
      text = "Aggie raised " + x.severity + " " + what(x) + " for " + x.caller_name + (x.organisation ? ", " + x.organisation : "") + ". ";
      link = el("a", { href: "#/queue/" + encodeURIComponent(x.ticket_ref), text: "Open " + x.ticket_ref });
    }
    strip.replaceChildren(el("span", { text: text }), link, el("button", { type: "button", text: "Dismiss", onclick: function () { strip.hidden = true; } }));
    strip.hidden = false;
    document.body.classList.remove("flash"); void document.body.offsetWidth; document.body.classList.add("flash");
    clearTimeout(stripTimer);
    stripTimer = setTimeout(function () { strip.hidden = true; }, 20000);
  }

  // ---------- routing ----------
  function parse() {
    var p = location.hash.replace(/^#\/?/, "").split("/");
    var view = p[0] || "queue";
    if (view === "tickets" || view === "overview") view = "queue"; // older links
    return { view: view, arg: p[1] ? decodeURIComponent(p[1]) : null };
  }
  function route(navigated) {
    if (!state) return;
    var r = parse();
    document.querySelectorAll("[data-nav]").forEach(function (a) {
      if (a.dataset.nav === r.view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    if (r.view === "calls") renderCalls();
    else if (r.view === "incidents") renderIncidents();
    else renderQueue(r.arg, navigated);
    if (navigated && r.view !== "queue") window.scrollTo(0, 0);
  }
  window.addEventListener("hashchange", function () { route(true); });
  function go(hash) { if (location.hash !== hash) location.hash = hash; else route(true); }

  // ---------- queue view ----------
  function renderQueue(ref, navigated) {
    if (mounted !== "queue") {
      mounted = "queue";
      var search = el("input", { class: "qsearch", id: "qsearch", type: "search", placeholder: "Search reference, caller, system", "aria-label": "Search the queue", value: ui.q,
        oninput: function () { ui.q = search.value; drawList(); } });
      var show = el("select", { class: "qfilter", "aria-label": "Which tickets", onchange: function () { ui.show = show.value; drawList(); } }, [
        el("option", { value: "open", text: "Open" }), el("option", { value: "all", text: "All" }), el("option", { value: "done", text: "Closed" }),
      ]);
      show.value = ui.show;
      $("work").replaceChildren(
        el("section", { class: "board", id: "board", "aria-label": "Watch board" }),
        el("div", { class: "work", id: "workgrid" }, [
          el("section", { class: "queue-col", "aria-label": "Queue" }, [
            el("div", { class: "qtools" }, [search, show]),
            el("ul", { class: "qlist", id: "qlist" }),
            el("p", { class: "qfoot" }, ["Press ", el("kbd", { text: "?" }), " for shortcuts"]),
          ]),
          el("section", { class: "detail", id: "detail", "aria-live": "polite" }),
        ])
      );
    }
    if (ref) { ui.cursor = ref; freshRefs.delete(ref); }
    drawBoard(ref);
    drawList(ref);
    drawDetail(ref, navigated);
    $("workgrid").classList.toggle("has-detail", !!ref);
    $("work").classList.toggle("has-detail", !!ref);
  }

  /** Queue order: incidents in progress, then waiting (overdue and highest priority first), then worked, then closed. */
  function sections() {
    var q = ui.q.trim().toLowerCase();
    var list = state.tickets.filter(function (t) {
      if (ui.show === "open" && !isOpen(t)) return false;
      if (ui.show === "done" && isOpen(t)) return false;
      if (q && (t.ticket_ref + " " + t.caller_name + " " + (t.organisation || "") + " " + t.affected_system + " " + (CATEGORY[t.category] || "")).toLowerCase().indexOf(q) === -1) return false;
      return true;
    });
    var bySev = function (a, b) { return SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.created_at.localeCompare(b.created_at); };
    var out = [], used = new Set();
    state.incidents.filter(function (i) { return i.status !== "resolved"; }).forEach(function (i) {
      var ts = list.filter(function (t) { return t.linked_incident_ref === i.incident_ref && isOpen(t); }).sort(bySev);
      if (ts.length < 2) return;
      ts.forEach(function (t) { used.add(t.ticket_ref); });
      out.push({ title: i.incident_ref + " " + i.title, note: ts.length + " reports", incident: true, rows: ts });
    });
    var rest = list.filter(function (t) { return !used.has(t.ticket_ref); });
    var waiting = rest.filter(isWaiting).sort(function (a, b) { return (overdue(b) - overdue(a)) || bySev(a, b); });
    var worked = rest.filter(function (t) { return isOpen(t) && !isWaiting(t); }).sort(bySev);
    var done = rest.filter(function (t) { return !isOpen(t); }).sort(function (a, b) { return b.updated_at.localeCompare(a.updated_at); });
    if (waiting.length) out.push({ title: "Needs a handler", note: String(waiting.length), rows: waiting });
    if (worked.length) out.push({ title: "Being worked", note: String(worked.length), rows: worked });
    if (done.length) out.push({ title: "Closed", note: String(done.length), rows: done });
    return out;
  }
  function flatOrder() { return sections().reduce(function (a, s) { return a.concat(s.rows.map(function (t) { return t.ticket_ref; })); }, []); }

  function drawList(ref) {
    var ul = $("qlist");
    if (!ul) return;
    ref = ref === undefined ? parse().arg : ref;
    var secs = sections();
    if (!secs.length) {
      ul.replaceChildren(el("li", { class: "qempty" }, [
        el("b", { text: ui.q ? "Nothing matches " + ui.q : ui.show === "open" ? "No open tickets" : "No tickets here" }),
        ui.q ? "Clear the search, or switch to All." : "New tickets appear here the moment Aggie raises them.",
      ]));
      return;
    }
    var items = [];
    secs.forEach(function (s) {
      items.push(el("li", { class: "qgroup" + (s.incident ? " qgroup-incident" : "") }, [s.title, el("span", { text: s.note })]));
      s.rows.forEach(function (t) {
        var c = clock(t);
        var href = "#/queue/" + encodeURIComponent(t.ticket_ref);
        items.push(el("li", null, [el("a", {
          class: "qrow" + (isOpen(t) ? "" : " done") + (ui.cursor === t.ticket_ref && ref !== t.ticket_ref ? " cursor" : ""),
          href: href, "aria-current": ref === t.ticket_ref ? "true" : null, dataset: { ref: t.ticket_ref },
        }, [
          pm(t.severity),
          el("span", { class: "qrow-title" }, [what(t), freshRefs.has(t.ticket_ref) ? el("span", { class: "new-tag", text: "New" }) : null]),
          el("span", { class: "qrow-clock" }, [el("b", { class: c[2], text: c[0] }), el("span", { class: "muted", text: c[1] })]),
          el("span", { class: "qrow-sub" }, [el("span", { class: "ref", text: t.ticket_ref }), "  " + t.caller_name + (t.organisation ? ", " + t.organisation : "")]),
        ])]));
      });
    });
    ul.replaceChildren.apply(ul, items);
  }

  // ---------- watch board ----------
  function drawBoard(ref) {
    var box = $("board");
    if (!box) return;
    ref = ref === undefined ? parse().arg : ref;
    var now = Date.now();
    var span = RANGES[ui.range] * 60000;
    var end = now + span * 0.08, start = end - span, total = end - start;
    var x = function (t) { return ((t - start) / total) * 100; };
    var open = state.tickets.filter(isOpen);
    var shown = state.tickets.filter(function (t) { return isOpen(t) || ms(t.updated_at) > start; });

    var waiting = open.filter(isWaiting), late = open.filter(overdue);
    var verdict = late.length
      ? [el("b", { text: late.length + (late.length === 1 ? " ticket is" : " tickets are") + " past target." }), " Oldest first in the queue."]
      : waiting.length
        ? [el("b", { text: waiting.length + " waiting for a handler," }), " all inside target."]
        : open.length ? ["Every open ticket has a handler."] : ["Quiet watch. Nothing open."];

    var range = el("div", { class: "range", role: "group", "aria-label": "Time shown" }, Object.keys(RANGES).map(function (k) {
      return el("button", { type: "button", "aria-pressed": String(ui.range === k), text: "Last " + k,
        onclick: function () { ui.range = k; setPref("iw_range", k); drawBoard(); } });
    }));

    // grid and axis
    var step = ui.range === "1h" ? 10 : ui.range === "6h" ? 60 : 180;
    var ticks = [];
    var first = Math.ceil(start / (step * 60000)) * step * 60000;
    for (var tt = first; tt < end; tt += step * 60000) if (Math.abs(x(tt) - x(now)) > 3.5) ticks.push(tt);
    var gridLines = function () { return ticks.map(function (tt) { return el("i", { class: "grid-line", style: "left:" + x(tt) + "%" }); }); };

    var cells = [];
    // incident lane
    var incBars = state.incidents.map(function (i) {
      var ts = state.tickets.filter(function (t) { return t.linked_incident_ref === i.incident_ref; });
      if (!ts.length) return null;
      var s = Math.min.apply(null, ts.map(function (t) { return ms(t.created_at); }));
      var e = i.status === "resolved" ? ms(i.resolved_at || ts[0].updated_at) : now;
      if (e < start) return null;
      var l = Math.max(0, x(s)), w = Math.max(1.5, x(e) - l);
      return el("button", { type: "button", class: "ib" + (i.status === "resolved" ? " resolved" : ""), style: "left:" + l + "%;width:" + w + "%",
        title: i.incident_ref + ": " + i.title, text: i.incident_ref + " " + i.title, onclick: function () { go("#/incidents"); } });
    }).filter(Boolean);
    cells.push(el("span", { class: "lane-label lane-label-incidents", text: "Incidents" }));
    cells.push(el("div", { class: "lane lane-incidents" }, gridLines().concat(incBars)));

    SEV.forEach(function (s) {
      var ts = shown.filter(function (t) { return t.severity === s; }).sort(function (a, b) { return a.created_at.localeCompare(b.created_at); });
      var rows = [];
      var bars = ts.map(function (t) {
        var s0 = ms(t.created_at), e0 = isOpen(t) ? now : ms(t.updated_at);
        var l = Math.max(0, x(s0)), r = Math.min(100, x(e0));
        var w = Math.max(0.6, r - l);
        var row = 0;
        while (rows[row] !== undefined && rows[row] > l - 0.5) row++;
        rows[row] = l + Math.max(w, 7);
        var top = 4 + row * 26;
        var parts = [el("button", {
          type: "button", class: "tk" + (isWaiting(t) ? " waiting" : "") + (!isOpen(t) ? " done" : "") + (x(s0) < 0 ? " clipped" : "") + (ref === t.ticket_ref ? " sel" : ""),
          dataset: { sev: s }, style: "left:" + l + "%;width:" + w + "%;top:" + top + "px",
          title: t.ticket_ref + ", " + what(t) + ", raised " + when(t.created_at), text: w < 6 && l > 8 ? "" : t.ticket_ref, "aria-label": t.ticket_ref + ", " + what(t),
          onclick: function () { go("#/queue/" + encodeURIComponent(t.ticket_ref)); },
        })];
        if (w < 6 && l > 8) parts.push(el("span", { class: "tk-label", style: "left:" + l + "%;top:" + top + "px", text: t.ticket_ref }));
        if (isOpen(t)) {
          var tx = x(targetAt(t));
          if (tx > 0 && tx <= 100) parts.push(el("i", { class: "target", style: "left:" + tx + "%;top:" + (top - 3) + "px", title: "Response target" }));
        }
        return parts;
      });
      var h = Math.max(1, rows.length) * 26 + 6;
      cells.push(el("span", { class: "lane-label", style: "height:" + h + "px" }, [pm(s)]));
      cells.push(el("div", { class: "lane", style: "height:" + h + "px" }, gridLines().concat([].concat.apply([], bars))));
    });
    cells.push(el("span", null));
    cells.push(el("div", { class: "axis" }, ticks.map(function (tt) { return el("span", { style: "left:" + x(tt) + "%", text: fTime.format(new Date(tt)) }); })));

    var lanes = el("div", { class: "lanes" }, cells);
    lanes.append(el("i", { class: "now-line", style: "left:calc(54px + (100% - 54px) * " + (x(now) / 100) + ")" }, [el("span", { text: "Now" })]));

    box.replaceChildren(
      el("div", { class: "board-head" }, [el("h1", { text: "Watch board" }), el("p", { class: "board-verdict" }, verdict), range]),
      lanes,
      el("p", { class: "board-key" }, [
        el("span", null, [el("i", { class: "key-sw waiting" }), "Waiting for a handler"]),
        el("span", null, [el("i", { class: "key-sw worked" }), "Being worked"]),
        el("span", null, [el("i", { class: "key-sw tgt" }), "Response target"]),
        el("span", { text: "P1 15 min, P2 1 hour, P3 4 hours, P4 8 hours" }),
      ])
    );
    if (window.matchMedia("(max-width: 820px)").matches) lanes.querySelector(".now-line").style.left = "calc(36px + (100% - 36px) * " + (x(now) / 100) + ")";
  }

  // ---------- detail pane ----------
  var NEXT = {
    new: [["in_progress", "Start work", "s", "go"], ["escalated", "Escalate", "e", "alarm"], ["resolved", "Mark resolved", "r"]],
    triaged: [["in_progress", "Start work", "s", "go"], ["escalated", "Escalate", "e", "alarm"], ["resolved", "Mark resolved", "r"]],
    escalated: [["in_progress", "Start work", "s", "go"], ["resolved", "Mark resolved", "r"]],
    in_progress: [["resolved", "Mark resolved", "r", "go"], ["escalated", "Escalate", "e", "alarm"]],
    resolved: [["closed", "Close ticket", "c", "go"], ["in_progress", "Reopen", "o"]],
    closed: [["in_progress", "Reopen", "o", "go"]],
  };
  var detailFor = null, noteDrafts = {};

  function drawDetail(ref, navigated) {
    var pane = $("detail");
    if (!pane) return;
    if (!ref) { detailFor = null; pane.replaceChildren(summary()); return; }
    if (navigated || detailFor !== ref) pane.replaceChildren(el("p", { class: "muted", text: "Opening " + ref }));
    api("/board/api/tickets/" + encodeURIComponent(ref)).then(function (d) {
      if (parse().arg !== ref) return;
      detailFor = ref;
      var ta = $("note-text");
      if (ta) noteDrafts[ref] = ta.value;
      var hadFocus = document.activeElement === ta;
      pane.replaceChildren.apply(pane, ticketView(d));
      if (hadFocus) { $("note-text").focus(); }
    }).catch(function (e) {
      pane.replaceChildren(el("div", { class: "qempty" }, [el("b", { text: "Couldn't open " + ref }), e.message]));
    });
  }

  function save(ref, payload, msg) {
    msg.className = "msg"; msg.textContent = "Saving";
    return api("/board/api/tickets/" + encodeURIComponent(ref), {
      method: "POST", headers: { "Content-Type": "application/json", "X-Board-Request": "1" }, body: JSON.stringify(payload),
    }).then(function () { msg.textContent = payload.status ? "Status changed to " + STATUS[payload.status].toLowerCase() : "Note added"; poll(); })
      .catch(function (e) { msg.className = "msg err"; msg.textContent = e.message; throw e; });
  }

  function ticketView(d) {
    var t = d.ticket, calls = d.calls || [], inc = d.incident, c = clock(t);
    var msg = el("span", { class: "msg", role: "status" });
    var acts = (NEXT[t.status] || []).map(function (a) {
      return el("button", { type: "button", class: "btn" + (a[3] === "go" ? " btn-go" : a[3] === "alarm" ? " btn-alarm" : ""), dataset: { key: a[2], status: a[0] },
        onclick: function (ev) { var b = ev.currentTarget; b.disabled = true; save(t.ticket_ref, { status: a[0] }, msg).catch(function () { b.disabled = false; }); } },
        [a[1], el("kbd", { text: a[2].toUpperCase() })]);
    });

    var main = [];
    main.push(el("section", { class: "dsec" }, [el("h3", { text: "What the caller reported" }),
      el("p", { class: "prose", text: t.description }),
      el("p", { class: "prose muted", text: t.containment_actions_taken && t.containment_actions_taken.length ? "Already done: " + t.containment_actions_taken.join("; ") + "." : "The caller hadn't done anything to contain it yet." }),
    ]));
    if (inc) main.push(el("div", { class: "linked" }, [el("a", { href: "#/incidents", text: inc.incident_ref }), el("span", { text: "Part of " + inc.title + ", " + (INC_STATUS[inc.status] || inc.status).toLowerCase() + "." })]));
    main.push(el("section", { class: "dsec" }, [el("h3", { text: "Aggie's call" })].concat(calls.length ? calls.map(function (cl) {
      return el("div", null, [
        el("p", { class: "callhead" }, [el("span", { text: when(cl.logged_at) }), check(cl.verification_status), cl.transfer_priority ? el("span", { text: cl.transfer_priority + " transfer" }) : null]),
        el("p", { class: "prose", text: cl.summary }),
        cl.advice_given ? el("div", { class: "said", style: "margin-top:10px" }, [el("b", { text: "Advice Aggie gave" }), cl.advice_given]) : null,
        cl.notes ? el("div", { class: "said flag", style: "margin-top:10px" }, [el("b", { text: "Flagged for the handler" }), cl.notes]) : null,
      ]);
    }) : [el("p", { class: "muted", text: "Aggie didn't log a call for this ticket." })])));

    var log = el("ol", { class: "log" }, [el("li", null, [el("time", { text: when(t.created_at) }), el("span", null, [el("span", { class: "k-raised", text: "Raised by Aggie" }), ", assigned to " + t.assigned_team])])]
      .concat((t.notes || []).map(function (n) {
        return el("li", null, [el("time", { text: when(n.at) }), el("span", null, [el("span", { class: n.kind === "status" ? "k-status" : "", text: n.text }), el("span", { class: "by", text: "  " + n.author })])]);
      })));
    var ta = el("textarea", { id: "note-text", placeholder: "What you did, found or told the client", "aria-label": "Note" });
    ta.value = noteDrafts[t.ticket_ref] || "";
    var nmsg = el("span", { class: "msg", role: "status" });
    var nb = el("button", { class: "btn btn-go", type: "submit" }, ["Add note"]);
    var form = el("form", { class: "note-form", onsubmit: function (e) {
      e.preventDefault();
      if (!ta.value.trim()) { nmsg.className = "msg err"; nmsg.textContent = "Write the note first."; ta.focus(); return; }
      nb.disabled = true;
      save(t.ticket_ref, { note: ta.value.trim() }, nmsg).then(function () { ta.value = ""; noteDrafts[t.ticket_ref] = ""; }).catch(function () {}).finally(function () { nb.disabled = false; });
    } }, [ta, el("div", { class: "note-row" }, [nmsg, nb])]);
    main.push(el("section", { class: "dsec" }, [el("h3", { text: "Log" }), log, form]));

    var call = calls[0];
    var props = el("dl", { class: "props" });
    [["Caller", t.caller_name + (d.customer && d.customer.role ? ", " + d.customer.role : "")], ["Organisation", t.organisation || "Unknown"], ["Client tier", d.customer && d.customer.tier ? d.customer.tier[0].toUpperCase() + d.customer.tier.slice(1) : "Not on file"], ["Phone", t.caller_phone || "Unknown"], ["Identity", check(call && call.verification_status)],
      ["Discovered", t.time_detected ? when(t.time_detected) : "Unknown"], ["Raised", when(t.created_at)], ["Team", t.assigned_team],
      ["Target", "Respond within " + dur(TARGET_MIN[t.severity])], ["First response", t.first_response_at ? when(t.first_response_at) : "Not yet"]].forEach(function (p) {
      props.append(el("dt", { text: p[0] }), el("dd", null, [p[1]]));
    });

    return [
      el("a", { class: "btn detail-close", href: "#/queue", text: "Back to the queue" }),
      el("header", { class: "dhead", dataset: { sev: t.severity } }, [
        el("div", { class: "did" }, [pm(t.severity), el("span", { class: "ref", text: t.ticket_ref }), statusTag(t.status)]),
        el("h2", { text: what(t) }),
        el("div", { class: "dclock" }, [el("b", { class: c[2], text: c[0] }), el("span", { text: c[1] })]),
      ]),
      el("div", { class: "acts" }, acts.concat([msg])),
      el("div", { class: "dbody" }, [el("div", { class: "dmain" }, main), el("aside", null, [el("div", { class: "side-block" }, [el("h3", { class: "side-h", text: "Details" }), props])])]),
    ];
  }

  function summary() {
    var open = state.tickets.filter(isOpen);
    var waiting = open.filter(isWaiting).sort(function (a, b) { return (overdue(b) - overdue(a)) || SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.created_at.localeCompare(b.created_at); });
    var lead, sub;
    if (waiting.length) { lead = waiting.length === 1 ? "One ticket needs a handler." : waiting.length + " tickets need a handler."; sub = "Start with the one below. The queue is ranked by how close each ticket is to its response target."; }
    else if (open.length) { lead = "Everything open is being worked."; sub = open.length + " open " + (open.length === 1 ? "ticket" : "tickets") + ", all with a handler update."; }
    else { lead = "Quiet watch."; sub = "No open tickets. When Aggie raises one it appears on the board and at the top of the queue."; }

    var nx = waiting[0];
    var next = nx ? el("a", { class: "next-up", href: "#/queue/" + encodeURIComponent(nx.ticket_ref), dataset: { sev: nx.severity } }, [
      el("small", { text: "Take this one next" }),
      pm(nx.severity),
      el("span", null, [el("strong", { text: what(nx) }), el("br"), el("span", { class: "muted", text: nx.ticket_ref + ", " + nx.caller_name + (nx.organisation ? ", " + nx.organisation : "") })]),
      el("span", { class: "qrow-clock" }, [el("b", { class: clock(nx)[2], text: clock(nx)[0] }), el("span", { class: "muted", text: clock(nx)[1] })]),
    ]) : null;

    var tally = el("div", { class: "tally" }, SEV.map(function (s) {
      var n = open.filter(function (t) { return t.severity === s; }).length;
      var w = open.filter(function (t) { return t.severity === s && isWaiting(t); }).length;
      return el("div", null, [pm(s), el("b", { class: n ? "" : "zero", text: String(n) }), el("small", { text: n ? (w ? w + " waiting" : "all worked") : "none open" })]);
    }));

    var log = el("ol", { class: "log" }, state.activity.slice(0, 10).map(function (e) {
      var kind = e.kind === "raised" ? "k-raised" : e.kind === "outbreak" ? "k-outbreak" : e.kind === "status" ? "k-status" : "";
      return el("li", null, [el("time", { text: when(e.at) }), el("span", null, [
        e.ticket_ref ? el("a", { class: "ref", href: "#/queue/" + encodeURIComponent(e.ticket_ref), text: e.ticket_ref }) : null, e.ticket_ref ? "  " : "",
        el("span", { class: kind, text: e.text }), e.kind === "note" || e.kind === "status" ? el("span", { class: "by", text: "  " + e.by }) : null,
      ])]);
    }));

    return el("div", { class: "summary" }, [
      el("div", null, [el("p", { class: "summary-lead", text: lead }), el("p", { text: sub })]),
      next, tally,
      el("section", { class: "dsec" }, [el("h3", { text: "Recent activity" }), state.activity.length ? log : el("p", { class: "muted", text: "Nothing yet." })]),
      el("p", { class: "hint" }, ["Use ", el("kbd", { text: "J" }), " and ", el("kbd", { text: "K" }), " to move through the queue and ", el("kbd", { text: "Enter" }), " to open a ticket."]),
    ]);
  }

  // ---------- calls ----------
  function renderCalls() {
    mounted = "calls";
    $("work").classList.remove("has-detail");
    var calls = state.calls.filter(function (c) { return ui.callFilter === "all" || c.verification_status !== "Verified"; });
    var sel = el("select", { class: "qfilter", "aria-label": "Which calls", onchange: function () { ui.callFilter = sel.value; renderCalls(); } }, [
      el("option", { value: "all", text: "All calls" }), el("option", { value: "flagged", text: "Failed or unverified" }),
    ]);
    sel.value = ui.callFilter;
    var body = calls.length ? el("div", { class: "table-wrap" }, [el("table", { class: "table" }, [
      el("thead", null, [el("tr", null, ["Time", "Caller", "Identity", "Reason", "Ticket", "Aggie's summary"].map(function (h) { return el("th", { scope: "col", text: h }); }))]),
      el("tbody", null, calls.map(function (c) {
        return el("tr", { class: c.verification_status === "Failed" ? "failed" : c.verification_status === "Unverified" ? "flagged" : null }, [
          el("td", { text: when(c.logged_at) }),
          el("td", null, [el("b", { text: c.caller_name || "Unknown caller" }), c.organisation ? el("div", { class: "muted", text: c.organisation }) : null]),
          el("td", null, [check(c.verification_status)]),
          el("td", { text: REASON[c.call_reason] || c.call_reason }),
          el("td", null, [c.ticket_ref ? el("a", { class: "ref", href: "#/queue/" + encodeURIComponent(c.ticket_ref), text: c.ticket_ref }) : el("span", { class: "muted", text: "None" })]),
          el("td", { class: "sum" }, [c.summary, c.notes ? el("div", { class: "said flag", style: "margin-top:6px" }, [el("b", { text: "Flag" }), c.notes]) : null]),
        ]);
      })),
    ])]) : el("p", { class: "qempty" }, [el("b", { text: "No calls to show" }), ui.callFilter === "all" ? "Every call Aggie handles is logged here when she hands over." : "Every logged caller passed the identity check."]);
    $("work").replaceChildren(el("div", { class: "page" }, [
      el("div", { class: "page-head" }, [el("h1", { text: "Calls" }), el("p", { text: "Every call Aggie handled, newest first, with the identity check she ran." }), sel]),
      body,
    ]));
  }

  // ---------- incidents ----------
  function renderIncidents() {
    mounted = "incidents";
    $("work").classList.remove("has-detail");
    var list = state.incidents.slice().sort(function (a, b) {
      var ar = a.status === "resolved", br = b.status === "resolved";
      return ar !== br ? (ar ? 1 : -1) : b.started_at.localeCompare(a.started_at);
    });
    $("work").replaceChildren(el("div", { class: "page" }, [
      el("div", { class: "page-head" }, [el("h1", { text: "Incidents" }),
        el("p", { text: "Problems already affecting several clients. When a caller matches one, Aggie tells them Ironwatch is aware and links their ticket. Three similar reports within an hour open a new one automatically." })]),
      list.length ? el("div", { class: "inc-list" }, list.map(function (i) {
        var resolved = i.status === "resolved";
        var msg = el("span", { class: "msg", role: "status" });
        var btn = el("button", { type: "button", class: "btn" + (resolved ? "" : " btn-go"), text: resolved ? "Reopen" : "Mark resolved", onclick: function () {
          btn.disabled = true; msg.className = "msg"; msg.textContent = "Saving";
          api("/board/api/incidents/" + encodeURIComponent(i.incident_ref), {
            method: "POST", headers: { "Content-Type": "application/json", "X-Board-Request": "1" }, body: JSON.stringify({ status: resolved ? "investigating" : "resolved" }),
          }).then(function () { msg.textContent = resolved ? "Reopened" : "Resolved"; poll(); })
            .catch(function (e) { msg.className = "msg err"; msg.textContent = e.message; btn.disabled = false; });
        } });
        return el("article", { class: "inc" + (resolved ? " is-resolved" : "") }, [
          el("div", { class: "inc-ref" }, [i.incident_ref, el("small", { text: INC_STATUS[i.status] || i.status }), i.auto_detected ? el("span", { class: "auto-tag", text: "Detected by the desk" }) : null]),
          el("div", null, [
            el("h2", { text: i.title }),
            el("p", { class: "systems", text: "Affects " + i.affected_systems.join(", ") + ". " + (i.auto_detected ? "Detected " : "Opened ") + when(i.started_at) + (resolved && i.resolved_at ? ", resolved " + when(i.resolved_at) : "") + "." }),
            el("div", { class: "said" }, [el("b", { text: "What Aggie tells callers" }), i.caller_guidance]),
          ]),
          el("div", { class: "inc-side" }, [
            el("span", { class: "muted", text: i.linked_tickets.length ? i.linked_tickets.length + " linked " + (i.linked_tickets.length === 1 ? "ticket" : "tickets") : "No linked tickets yet" }),
            el("div", { class: "tks" }, i.linked_tickets.map(function (r) { return el("a", { class: "ref", href: "#/queue/" + encodeURIComponent(r), text: r }); })),
            el("div", null, [btn, " ", msg]),
          ]),
        ]);
      })) : el("p", { class: "qempty", text: "No incidents recorded." }),
    ]));
  }

  // ---------- name and shortcuts ----------
  $("handler").addEventListener("click", function () {
    var d = $("name-sheet"); $("name-input").value = myName(); d.showModal(); $("name-input").select();
  });
  $("name-sheet").addEventListener("close", function () {
    if ($("name-sheet").returnValue === "save") { setPref("iw_name", $("name-input").value.trim().slice(0, 40)); if (state) chrome(); }
  });
  $("keys-btn").addEventListener("click", function () { $("keys-sheet").showModal(); });
  $("live").addEventListener("click", togglePause);

  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    var tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || document.querySelector("dialog[open]")) {
      if (e.key === "Escape" && tag !== "select") e.target.blur();
      return;
    }
    var k = e.key.toLowerCase(), r = parse();
    if (k === "?") { e.preventDefault(); $("keys-sheet").showModal(); return; }
    if (k === "p") { togglePause(); return; }
    if (k === "1") return go("#/queue");
    if (k === "2") return go("#/calls");
    if (k === "3") return go("#/incidents");
    if (r.view !== "queue") return;
    if (k === "/") { e.preventDefault(); $("qsearch").focus(); return; }
    if (k === "j" || k === "k" || e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      var order = flatOrder(); if (!order.length) return;
      var i = order.indexOf(ui.cursor);
      i = (k === "j" || e.key === "ArrowDown") ? Math.min(order.length - 1, i + 1) : Math.max(0, i - 1);
      ui.cursor = order[i];
      if (r.arg) go("#/queue/" + encodeURIComponent(ui.cursor));
      else { drawList(); var row = document.querySelector('.qrow[data-ref="' + ui.cursor + '"]'); if (row) row.scrollIntoView({ block: "nearest" }); }
      return;
    }
    if (e.key === "Enter" && ui.cursor && !r.arg) { go("#/queue/" + encodeURIComponent(ui.cursor)); return; }
    if (e.key === "Escape" && r.arg) { go("#/queue"); return; }
    if (r.arg) {
      if (k === "n") { e.preventDefault(); var ta = $("note-text"); if (ta) ta.focus(); return; }
      var b = document.querySelector('.acts .btn[data-key="' + k + '"]');
      if (b && !b.disabled) b.click();
    }
  });

  // Clocks and the board move on their own: redraw them every 20 seconds.
  setInterval(function () {
    live();
    if (!state || paused || parse().view !== "queue" || mounted !== "queue") return;
    var a = parse().arg;
    drawBoard(a); drawList(a);
    if (!a) drawDetail(null);
  }, 20000);

  if (!location.hash) history.replaceState(null, "", "#/queue");
  poll();
})();
