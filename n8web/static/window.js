// Large window for a finding over the current state, in addition to the side panel. The panel (core/scripts/report.py, n8panel)
// holds the findings, their order, fixes and history; /findings/ID/window brings the rest, from the same data as the finding page.
(function () {
  var panel = window.n8panel;
  if (!panel) return;
  var P = panel.P, esc = panel.esc;
  var TABS = [["f", "Overview"], ["g", "Affected"], ["m", "Fix"], ["v", "History"]];
  var NAMES = { g: "affected", m: "fix", v: "history" };
  var nets = ((document.querySelector("main").dataset.nets || "").match(/\S+/g) || []);
  var on = false, tab = "f", want = null, parts = {}, load = null, back = null, pushed = false, last = null;

  var bg = document.createElement("div");
  bg.className = "wbg";
  bg.innerHTML = '<div class="win" role="dialog" aria-modal="true" tabindex="-1"><div class="w-h"></div><div class="w-t"><div role="tablist" style="display:flex;gap:4px"></div><span class="sp"></span><div class="w-a"></div></div>'
    + '<div class="w-b" role="tabpanel"></div><div class="w-f"><span><kbd>←</kbd><kbd>→</kbd> previous / next finding</span><span data-key><kbd>↑</kbd><kbd>↓</kbd> entry</span><span><kbd>Esc</kbd> back to the side panel</span></div></div>';
  document.body.appendChild(bg);
  var win = bg.firstChild, head = win.querySelector(".w-h"), tabs = win.querySelector("[role=tablist]"), acts = win.querySelector(".w-a"), body = win.querySelector(".w-b");

  function each(root, sel, fn) { Array.prototype.forEach.call(root.querySelectorAll(sel), fn); }
  function shown() { return Array.prototype.filter.call(document.querySelectorAll("#ft tbody tr"), function (r) { return !r.classList.contains("hide"); }); }
  function hash() { return "#" + panel.sel() + (NAMES[tab] ? "/" + NAMES[tab] : ""); }
  function address(push) { history[push ? "pushState" : "replaceState"](null, "", hash()); }
  function parse() {
    var m = location.hash.match(/^#(NWATCH-\d+)(?:\/(\w+))?$/);
    if (!m || !P.f[m[1]]) return null;
    return [m[1], Object.keys(NAMES).filter(function (k) { return NAMES[k] === m[2]; })[0] || "f"];
  }
  function copy(text, btn) {
    var old = btn.dataset.label = btn.dataset.label || btn.textContent;
    function said(ok) { btn.textContent = ok ? "Copied" : "Copy failed"; setTimeout(function () { btn.textContent = old; }, 1500); }
    function old_way() {                                   // no clipboard without HTTPS
      var t = document.createElement("textarea"), ok = false;
      t.value = text; win.appendChild(t); t.select();
      try { ok = document.execCommand("copy"); } catch (e) { /* said below */ }
      t.remove(); btn.focus(); said(ok);
    }
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () { said(true); }, old_way); else old_way();
  }

  function show(id, t, entry, from) {
    back = from || document.activeElement;
    if (id !== panel.sel()) panel.open(id);
    tab = t; want = entry || null;
    if (!on) {
      on = true;
      var bar = window.innerWidth - document.documentElement.clientWidth;
      document.documentElement.style.overflow = "hidden";
      document.body.style.paddingRight = bar + "px";         // the page behind must not move
      bg.classList.add("on");
    }
    render(); win.focus({ preventScroll: true });
  }
  function hide(gone) {                                    // gone: the browser has already left the address of the window
    if (!on) return;
    on = false; bg.classList.remove("on");
    document.documentElement.style.overflow = ""; document.body.style.paddingRight = "";
    panel.open(panel.sel(), tab);
    if (!gone) { if (pushed) history.back(); else history.replaceState(null, "", location.pathname + location.search); }
    pushed = false;
    var to = back && back.isConnected && back !== document.body ? back : document.getElementById("dBig");
    if (to) to.focus({ preventScroll: true });
  }
  function openNew(id, t, entry, from) { var push = !on; show(id, t, entry, from); if (push) { address(true); pushed = true; } }
  function go(id) { panel.open(id); want = null; address(); render(); }
  function step(d) {
    var r = shown(), i = r.findIndex(function (x) { return x.dataset.id === panel.sel(); });
    if (r[i + d]) { go(r[i + d].dataset.id); win.focus({ preventScroll: true }); }
  }
  function setTab(t) { tab = t; address(); render(); }

  // ---- content ------------------------------------------------------------------------------------------------
  function fetchParts(id) {
    if (load && load.id === id) return;
    if (load) load.ctl.abort();
    var ctl = new AbortController(), me = load = { id: id, ctl: ctl };
    fetch("/findings/" + id + "/window" + (nets.length ? "?" + nets.map(function (n) { return "net=" + encodeURIComponent(n); }).join("&") : ""),
      { credentials: "same-origin", signal: ctl.signal }).then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.text();
    }).then(function (html) {
      var root = new DOMParser().parseFromString(html, "text/html").getElementById("winparts");
      if (!root) throw new Error("signed out");            // the sign-in page instead of the finding
      parts[id] = document.importNode(root, true);
    }).catch(function (e) { if (e.name !== "AbortError") parts[id] = null; }).then(function () {
      if (load === me) load = null;
      if (on && panel.sel() === id && id in parts) render();
    });
  }
  function render() {
    var id = panel.sel(), f = P.f[id], st = panel.sv(f.s), rows = shown(), i = rows.findIndex(function (r) { return r.dataset.id === id; }), x = parts[id];
    if (!x) fetchParts(id);
    win.setAttribute("aria-label", f.t);
    var had = document.activeElement && head.contains(document.activeElement) ? document.activeElement.dataset.k : null;
    head.innerHTML = '<div><div class="w-m"><span class="b" style="--sev:var(' + st[1] + ')">' + st[0] + "</span>" + (f.sc && f.sc.severity ? "<span>" + esc(f.sc.severity) + "</span><span>·</span>" : "")
      + "<span>" + esc(f.cat) + "</span><span>·</span><span>" + esc(id) + "</span></div><h2>" + esc(f.t) + '</h2></div><div class="w-n"><button type="button" class="wb" data-k="prev" aria-label="Previous finding"' + (i <= 0 ? " disabled" : "")
      + '>←</button><span class="pos">' + (i < 0 ? "–" : i + 1) + " / " + rows.length + '</span><button type="button" class="wb" data-k="next" aria-label="Next finding"' + (i < 0 || i >= rows.length - 1 ? " disabled" : "")
      + '>→</button><button type="button" class="wb" data-k="link">Copy link</button><button type="button" class="wb" data-k="close" data-close>close ✕</button></div>';
    var n = { g: x ? +x.dataset.n : f.d.length, m: f.mi.length > 1 ? f.mi.length : 0 };
    var inTabs = tabs.contains(document.activeElement);
    tabs.innerHTML = TABS.map(function (t) {
      return '<button type="button" class="dtab' + (t[0] === tab ? " on" : "") + '" role="tab" aria-selected="' + (t[0] === tab) + '" data-t="' + t[0] + '">' + (t[0] === "g" && x && +x.dataset.n ? esc(x.dataset.label) : t[1] + (n[t[0]] ? " (" + n[t[0]] + ")" : "")) + "</button>";
    }).join("");
    acts.innerHTML = x ? x.querySelector("[data-actions]").innerHTML : "";
    if (inTabs) tabs.querySelector(".on").focus();
    if (had) (head.querySelector('[data-k="' + had + '"]:not(:disabled)') || win).focus();
    body.className = "w-b"; body.textContent = ""; body.scrollTop = 0;
    var several = false;
    if (tab === "m") {
      if (f.mi.length) body.classList.add("fxb");
      body.innerHTML = f.mi.length ? f.mi.map(function (mid, k) { return fix(mid, k ? null : x); }).join("") : panel.mitiHtml(f);
    } else if (tab === "v") {
      var hv = P.hv || {}, rs = (hv.f || {})[id] || [];
      if (rs.length) body.innerHTML = panel.hvTable(hv.runs, rs.map(function (r) { return [r[0], r[1], r[2]]; }), "Device");
      else say("No device was affected here in the stored runs.");
    } else if (x) {
      var pane = x.querySelector('[data-pane="' + tab + '"]').cloneNode(true);
      body.appendChild(pane);
      if (tab === "f") body.classList.add("ovb");
      if (tab === "g") several = affected(pane);
    } else if (x === null) {
      delete parts[id];                                    // the next try asks again
      say("The finding could not be loaded. You may be signed out. ");
      var a = document.createElement("a"); a.href = "/findings/" + id; a.textContent = "Open the page of the finding"; body.firstChild.appendChild(a);
      if (load) { load.ctl.abort(); load = null; }
    } else say("Loading …");
    win.querySelector("[data-key]").hidden = !several;
    if (on && !win.contains(document.activeElement)) win.focus({ preventScroll: true });
  }
  function fix(mid, x) {                                   // what to do at the left, where and how far at the right
    var p = panel.miti(mid), m = p.m, dev = x && +x.dataset.n ? Array.prototype.slice.call(x.querySelectorAll('[data-pane="f"] [data-show]'), 0, 8) : [];
    function part(h, html) { return html ? "<div><h3>" + h + "</h3>" + html + "</div>" : ""; }
    return '<section class="fx"><div class="ov"><div><div class="mh">' + p.tags + '</div><p class="lead">' + esc(m.title || mid) + "</p>" + (m.where ? '<p class="muted">' + esc(m.where) + "</p>" : "") + "</div>" + p.warn
      + (m.before ? '<div class="bf"><h3>Check before</h3><p>' + esc(m.before) + "</p></div>" : "")
      + part("Steps", (m.steps || []).length ? '<ol class="st">' + m.steps.map(function (s) { return "<li><p>" + esc(s) + "</p></li>"; }).join("") + "</ol>" : "")
      + part("Check that it worked", p.check) + "</div>"
      + '<aside class="ov-r">' + (dev.length ? '<div class="ov-h"><h3>' + (/^Not/.test(x.dataset.label) ? "Not verified here" : "Affected here") + '</h3>' + (+x.dataset.n > 1 ? '<button type="button" class="w-link" data-go="g">Show all ' + x.dataset.n + ' →</button>' : "") + '</div><div class="el-l">' + dev.map(function (b) { return b.outerHTML; }).join("") + "</div>" : "")
      + '<div class="rl">' + part("This fix covers", p.fixes) + part("Progress according to the scan", "<p>" + p.prog + "</p>") + part("Planning", p.plan) + "</div></aside></section>";
  }
  function say(t) { var p = document.createElement("p"); p.className = "muted"; p.style.margin = "0"; p.textContent = t; body.appendChild(p); }
  function affected(pane) {                                // -> are there several entries to choose from?
    var list = pane.querySelectorAll("[data-pick]");
    if (!list.length) return false;
    var arts = pane.querySelectorAll("[data-ev]"), hit = null, q = pane.querySelector("[data-q]");
    if (want !== null) Array.prototype.forEach.call(arts, function (a) { if (a.dataset.entry === want) hit = a.dataset.ev; });
    body.classList.add("split"); body.classList.toggle("one", list.length === 1 && (hit === null || hit === list[0].dataset.pick));
    pick(hit === null ? list[0].dataset.pick : hit);
    if (q) q.oninput = function () {
      var term = q.value.trim().toLowerCase(), first = null;
      Array.prototype.forEach.call(list, function (b) {
        var ok = !term || (b.textContent + " " + arts[b.dataset.pick].textContent).toLowerCase().indexOf(term) >= 0;
        b.hidden = !ok; if (ok && !first) first = b;
      });
      var now = pane.querySelector("[data-pick].on");
      if (first && (!now || now.hidden)) pick(first.dataset.pick);
    };
    return list.length > 1;
  }
  function pick(i) {
    each(body, "[data-ev]", function (a) { a.hidden = a.dataset.ev !== i; if (!a.hidden) want = a.dataset.entry; });
    each(body, "[data-pick]", function (b) {
      var me = b.dataset.pick === i;
      b.classList.toggle("on", me);
      if (me) { b.setAttribute("aria-current", "true"); b.scrollIntoView({ block: "nearest" }); } else b.removeAttribute("aria-current");
    });
    body.querySelector(".ed").scrollTop = 0;
  }

  // ---- mouse and keys -------------------------------------------------------------------------------------------
  win.addEventListener("click", function (e) {
    var b = e.target.closest("button, a"), d = b ? b.dataset : null;
    if (!b) return;
    if (d.k === "prev") step(-1); else if (d.k === "next") step(1); else if (d.k === "close") hide();
    else if (d.k === "link") copy(location.origin + "/?v=all" + hash(), b);              // not the view: it may be a private one
    else if (d.t) setTab(d.t); else if (d.go) setTab(d.go);
    else if (d.show) { want = parts[panel.sel()].querySelector('[data-ev="' + d.show + '"]').dataset.entry; setTab("g"); }
    else if (d.pick) pick(d.pick);
    else if (d.ips) copy(d.ips.split(" ").join("\n"), b);
    else if ("copy" in d) copy(b.closest(".ev").querySelector("pre").textContent, b);
    else if (d.c) copy(d.c, b);
    else if (d.jump) { e.preventDefault(); go(d.jump); }
  });
  bg.addEventListener("mousedown", function (e) { if (e.target === bg) { e.preventDefault(); hide(); } });
  document.addEventListener("keydown", function (e) {      // the window comes first, the panel gets no key while it is open
    if (!on) return;
    e.stopImmediatePropagation();
    var typing = /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName), k = e.key;
    if (k === "Tab") {
      var f = Array.prototype.filter.call(win.querySelectorAll("button:not(:disabled), input, a[href], summary"), function (x) { return x.getClientRects().length; });
      var a = document.activeElement, end = e.shiftKey ? f[0] : f[f.length - 1];
      if (a === end || !win.contains(a) || (e.shiftKey && a === win)) { e.preventDefault(); f[e.shiftKey ? f.length - 1 : 0].focus(); }
    } else if (k === "Escape") {
      e.preventDefault();
      if (typing && e.target.value) { e.target.value = ""; e.target.dispatchEvent(new Event("input")); } else hide();
    } else if (e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
    else if (!typing && (k === "ArrowRight" || k === "ArrowLeft")) { e.preventDefault(); step(k === "ArrowRight" ? 1 : -1); }
    else if (tab === "g" && (k === "ArrowDown" || k === "ArrowUp")) {
      var list = Array.prototype.filter.call(body.querySelectorAll("[data-pick]"), function (b) { return !b.hidden; });
      var to = list[list.findIndex(function (b) { return b.classList.contains("on"); }) + (k === "ArrowDown" ? 1 : -1)];
      if (list.length > 1) e.preventDefault();
      if (to) { var inList = body.querySelector(".el-l").contains(document.activeElement); pick(to.dataset.pick); if (inList) to.focus({ preventScroll: true }); }
    }
  }, true);
  // Double click: the first click opens the panel and moves the tiles, so the second one counts for the finding of the first.
  document.addEventListener("click", function (e) {
    if (on) return;
    var t = e.target.closest(".tile, #ft tbody tr"), now = Date.now();
    if (last && e.detail > 1 && now - last.at < 500) {
      e.preventDefault(); e.stopImmediatePropagation();
      var id = last.id; last = null;
      window.getSelection().removeAllRanges();
      openNew(id, panel.tab());
      return;
    }
    last = t && e.detail === 1 && !e.target.closest("summary, details, a[href^='/']") ? { id: t.dataset.id, at: now } : null;
  }, true);
  document.addEventListener("click", function (e) {
    var b = e.target.closest("#dBig"), v = e.target.closest(".evl");
    if (b) openNew(panel.sel(), panel.tab(), null, b);
    else if (v) openNew(panel.sel(), "g", v.closest(".dev").dataset.e, v);
  });
  document.addEventListener("n8panel", function () {       // the panel was drawn: add the ways into the window
    var x = document.getElementById("dClose");
    if (x && !document.getElementById("dBig")) x.insertAdjacentHTML("beforebegin", '<button type="button" class="big" id="dBig" title="Open in a large window (or double-click the finding)">open large ⤢</button>');
    each(document, "#devs .dev", function (d) { d.insertAdjacentHTML("beforeend", '<button type="button" class="evl">Evidence ⤢</button>'); });
  });
  function fromAddress() {
    var h = parse();
    if (h) { panel.open(h[0]); pushed = pushed && on; show(h[0], h[1]); } else hide(true);
  }
  window.addEventListener("popstate", fromAddress);
  if (parse()) fromAddress();
})();
