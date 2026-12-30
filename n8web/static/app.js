// Table filters: <input type="search" data-filter="tbl"> and <button class="chip" data-for="tbl" data-val="OPEN">.
// Rows carry data-status / data-text. No inline scripts (CSP script-src 'self').
(function () {
  function apply(id) {
    var tbl = document.getElementById(id);
    if (!tbl) return;
    var inp = document.querySelector('input[data-filter="' + id + '"]');
    var term = inp ? inp.value.trim().toLowerCase() : "";
    var on = Array.prototype.map.call(document.querySelectorAll('.chip.on[data-for="' + id + '"]'), function (c) { return c.dataset.val; });
    // a long table (data-cap) starts with its first rows; a filter always looks at all of them
    var rows = tbl.querySelectorAll("tbody tr:not(.evrow)"), cap = +tbl.dataset.cap || 0;
    if (cap && (term || on.length || tbl.dataset.all || rows.length <= cap + 5)) cap = 0;
    var shown = 0;
    rows.forEach(function (tr) {
      var st = (tr.dataset.status || "").split(" ");
      var okS = !on.length || on.some(function (v) { return st.indexOf(v) >= 0; });
      var okT = !term || (tr.dataset.text || tr.textContent).toLowerCase().indexOf(term) >= 0;
      var ok = okS && okT && (!cap || shown < cap);
      tr.classList.toggle("hide", !ok);
      var ev = tr.nextElementSibling;                 // the evidence below an entry goes with it
      if (ev && ev.classList.contains("evrow")) ev.classList.toggle("hide", !ok);
      if (ok) shown++;
    });
    var c = document.querySelector('[data-count="' + id + '"]');
    if (c) c.textContent = cap ? shown + " of " + rows.length : shown;
    var all = document.querySelector('[data-showall="' + id + '"]');
    if (all) all.hidden = !cap;
  }
  document.querySelectorAll("table[data-cap]").forEach(function (t) {
    var b = document.createElement("button");
    b.type = "button"; b.className = "btn"; b.dataset.showall = t.id;
    b.textContent = "Show all " + t.querySelectorAll("tbody tr:not(.evrow)").length;
    b.addEventListener("click", function () { t.dataset.all = "1"; apply(t.id); });
    t.parentNode.insertAdjacentElement("afterend", b);
    apply(t.id);
  });
  document.querySelectorAll("input[data-filter]").forEach(function (i) {
    i.addEventListener("input", function () { apply(i.dataset.filter); });
  });
  document.querySelectorAll(".chip[data-for]").forEach(function (c) {
    c.addEventListener("click", function () {
      var id = c.dataset.for;
      document.querySelectorAll('.chip[data-for="' + id + '"]').forEach(function (o) { if (o !== c) o.classList.remove("on"); });
      c.classList.toggle("on");
      apply(id);
    });
  });
  document.querySelectorAll(".chip.on[data-for]").forEach(function (c) { apply(c.dataset.for); });
})();
// Sorting by a click on a heading: <table data-sortable="NAME"> with <th data-sort="text|num">. A cell gives its value in data-s
// (severity, status and dates by meaning), otherwise its text counts; empty cells are always last. First click: text A–Z,
// numbers highest first; second click: the other way round; third click: the order of the page again. data-order names the
// column (data-col) the page is sorted by. The choice stays in this tab, also when a filter loads the page again.
document.querySelectorAll("table[data-sortable]").forEach(function (tbl) {
  var body = tbl.tBodies[0], rows = Array.prototype.slice.call(body.rows), key = "n8sort:" + tbl.dataset.sortable;
  var heads = Array.prototype.slice.call(tbl.tHead.rows[0].cells), collator = new Intl.Collator("en", { numeric: true, sensitivity: "base" });
  var base = heads.findIndex(function (h) { return tbl.dataset.order && h.dataset.col === tbl.dataset.order; });
  var names = heads.map(function (h) { return h.dataset.sort ? h.textContent.trim() : ""; });
  function first(i) { return heads[i].dataset.sort === "num" ? "descending" : "ascending"; }
  function value(tr, i) {
    var c = tr.cells[i], v = (c.dataset.s !== undefined ? c.dataset.s : c.textContent).trim();
    return v === "" ? null : heads[i].dataset.sort === "num" ? Number(v) : v;
  }
  var col = base, dir = base < 0 ? "" : first(base);
  function show() {
    var list = rows;
    if (col >= 0) {
      var sign = dir === "ascending" ? 1 : -1, num = heads[col].dataset.sort === "num";
      list = rows.map(function (tr, n) { return { tr: tr, n: n, v: value(tr, col) }; }).sort(function (a, b) {
        if (a.v === null || b.v === null) return (a.v === null) - (b.v === null) || a.n - b.n;
        return sign * (num ? a.v - b.v : collator.compare(a.v, b.v)) || a.n - b.n;
      }).map(function (x) { return x.tr; });
    }
    list.forEach(function (tr) { body.appendChild(tr); });
    heads.forEach(function (h, i) { if (i === col) h.setAttribute("aria-sort", dir); else h.removeAttribute("aria-sort"); });
  }
  heads.forEach(function (h, i) {
    if (!h.dataset.sort) return;
    var b = document.createElement("button");
    b.type = "button"; b.className = "sortb"; b.textContent = h.textContent;
    h.textContent = ""; h.appendChild(b);
    b.addEventListener("click", function () {
      if (i !== col) { col = i; dir = first(i); }
      else if (dir === first(i)) dir = dir === "ascending" ? "descending" : "ascending";
      else { col = base; dir = base < 0 ? "" : first(base); }
      show();
      try {
        if (col === base && (base < 0 || dir === first(base))) sessionStorage.removeItem(key);
        else sessionStorage.setItem(key, dir + " " + names[col]);
      } catch (e) { /* no storage: the order holds until the page loads again */ }
    });
  });
  var kept = null;
  try { kept = /^(ascending|descending) (.+)$/.exec(sessionStorage.getItem(key) || ""); } catch (e) { /* see above */ }
  // kept by name: the position differs, because the tick column of the hosts is not always there
  if (kept && names.indexOf(kept[2]) >= 0) { col = names.indexOf(kept[2]); dir = kept[1]; }
  show();
});
// <select data-autosubmit> submits its form on change (no inline handlers: CSP)
document.querySelectorAll("select[data-autosubmit]").forEach(function (s) {
  s.addEventListener("change", function () { if (s.form) s.form.submit(); });
});
// live log of scan jobs: <pre data-joblog="ID"> polls /scans/ID/log (reloads the page when a running job ends)
document.querySelectorAll("pre[data-joblog]").forEach(function (pre) {
  var id = pre.dataset.joblog, off = 0, done = pre.dataset.done === "1", first = true;
  function tick() {
    fetch("/scans/" + id + "/log?offset=" + off, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
      if (first && (j.text || j.status !== "queued")) { pre.textContent = ""; first = false; }
      if (j.text) { pre.textContent += j.text; pre.scrollTop = pre.scrollHeight; }
      off = j.offset;
      if (j.status === "running" || j.status === "queued") { setTimeout(tick, 2000); }
      else if (!done) { location.href = "/scans?job=" + id; }
    }).catch(function () { setTimeout(tick, 5000); });
  }
  tick();
});
// whole table row acts like its link: <tr class="rowlink" data-href="…"> (inner links, text selection, Ctrl/Cmd/middle click keep working)
document.querySelectorAll("tr.rowlink[data-href]:not([data-panel])").forEach(function (tr) {
  tr.addEventListener("click", function (e) {
    if (e.target.closest("a, button, input, select, textarea") || window.getSelection().toString()) return;
    if (e.ctrlKey || e.metaKey || e.shiftKey) { window.open(tr.dataset.href, "_blank"); return; }
    location.href = tr.dataset.href;
  });
  tr.addEventListener("auxclick", function (e) { if (e.button === 1 && !e.target.closest("a")) window.open(tr.dataset.href, "_blank"); });
});
// Hosts: row / tile click opens the host panel without reloading the page, so the scroll position stays.
// Rows: <tr data-panel data-href="…">, links: <a data-panel href="…">. Falls back to a normal page load.
(function () {
  var wrap = document.getElementById("hostwrap");
  function go(url) { location.href = url; }
  function openPanel(url, push) {
    if (!wrap) return go(url);
    fetch(url, { credentials: "same-origin" }).then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.text();
    }).then(function (html) {
      var doc = new DOMParser().parseFromString(html, "text/html");
      var fresh = doc.getElementById("hostpanel"), old = document.getElementById("hostpanel");
      if (old) old.remove();
      if (fresh) { wrap.appendChild(document.importNode(fresh, true)); bind(document.getElementById("hostpanel")); }
      var abs = new URL(url, location.href).href;
      document.querySelectorAll("tr[data-panel]").forEach(function (tr) {
        tr.classList.toggle("rsel", !!fresh && new URL(tr.dataset.href, location.href).href === abs);
      });
      document.querySelectorAll("a.htile[data-panel]").forEach(function (t) { t.classList.toggle("sel", !!fresh && t.href === abs); });
      if (push) history.pushState({ panel: 1 }, "", url);
      var p = document.getElementById("hostpanel");
      if (p) {   // narrow screens: panel sits below the list, bring it into view
        var r = p.getBoundingClientRect();
        if (r.top > window.innerHeight * 0.6 || r.bottom < 0) p.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }).catch(function () { go(url); });
  }
  function newTab(e) { return e.ctrlKey || e.metaKey || e.shiftKey || e.button === 1; }
  function bind(root) {
    root.querySelectorAll("a[data-panel]").forEach(function (a) {
      a.addEventListener("click", function (e) { if (newTab(e)) return; e.preventDefault(); openPanel(a.getAttribute("href"), true); });
    });
  }
  document.querySelectorAll("tr[data-panel][data-href]").forEach(function (tr) {
    tr.addEventListener("click", function (e) {
      if (e.target.closest("a, button, input, select, textarea") || window.getSelection().toString()) return;
      if (newTab(e)) { window.open(tr.dataset.href, "_blank"); return; }
      openPanel(tr.dataset.href, true);
    });
    tr.addEventListener("auxclick", function (e) { if (e.button === 1 && !e.target.closest("a")) window.open(tr.dataset.href, "_blank"); });
  });
  bind(document);
  window.addEventListener("popstate", function () { if (wrap) openPanel(location.href, false); });
})();
// scan form: targets and steps only for "Hosts or networks", the list of profiles only for "Scan profile"
document.querySelectorAll("form input[name=kind]").forEach(function (r) {
  var form = r.form, box = form.querySelector("[data-recheck-only]");
  if (!box) return;
  var pbox = form.querySelector("[data-profile-only]"), psel = form.querySelector("[data-steps-of]");
  function sync() {
    var kind = form.querySelector("input[name=kind]:checked").value, off = kind !== "recheck";
    box.hidden = off;
    box.querySelectorAll("textarea, input").forEach(function (i) { i.disabled = off; });
    if (pbox) pbox.hidden = kind !== "profile";
    if (psel) {
      psel.disabled = kind !== "profile";
      var o = psel.options[psel.selectedIndex];
      form.querySelector("[data-steps-out]").textContent = "Targets: " + o.dataset.where + " · steps, set by the profile: " + (o.dataset.steps || "none, all its checks are switched off");
    }
  }
  if (psel) psel.addEventListener("change", sync);
  r.addEventListener("change", sync); sync();
});
// "select all" checkbox: <input type="checkbox" data-checkall="NAME"> toggles every checkbox name=NAME
document.querySelectorAll("input[data-checkall]").forEach(function (all) {
  all.addEventListener("change", function () {
    document.querySelectorAll('input[type=checkbox][name="' + all.dataset.checkall + '"]').forEach(function (c) {
      if (!c.closest("tr.hide")) c.checked = all.checked;
    });
  });
});

// Mark form on the finding page: all affected hosts or a searchable multi-choice, chips, save label.
(function () {
  document.querySelectorAll("form[data-markhosts]").forEach(function (form) {
    form.classList.add("js");
    var q = form.querySelector("[data-mh-q]"), rows = form.querySelectorAll(".mh-row"), count = form.querySelector("[data-mh-count]");
    var chips = form.querySelector("[data-mh-chips]"), save = form.querySelector("[data-mh-save]"), hint = form.querySelector("[data-mh-hint]");
    var total = rows.length, one = form.dataset.one || "host", many = form.dataset.many || "hosts";
    function picked() { return Array.prototype.filter.call(rows, function (r) { return r.querySelector("input").checked; }); }
    function update() {
      var scope = (form.querySelector('input[name="scope"]:checked') || {}).value;
      var kind = (form.querySelector('input[name="kind"]:checked') || {}).value;
      form.classList.toggle("pick", scope === "hosts");
      form.classList.toggle("acc", kind === "accepted");
      hint.textContent = kind === "accepted" ? "Still counts, shown as accepted – needs an owner and an expiry." : "False positive or not exploitable – counts 0 points.";
      var term = (q.value || "").trim().toLowerCase(), shown = 0;
      rows.forEach(function (r) { var ok = !term || r.dataset.text.indexOf(term) >= 0; r.classList.toggle("hide", !ok); if (ok) shown++; });
      var p = picked();
      count.textContent = shown + " of " + total + " shown · " + p.length + " selected";
      chips.textContent = "";
      p.slice(0, 8).forEach(function (r) {
        var b = document.createElement("button"); b.type = "button";
        var name = r.querySelector("b").textContent;
        b.textContent = name + " ×"; b.setAttribute("aria-label", "Remove " + name);
        b.addEventListener("click", function () { r.querySelector("input").checked = false; update(); });
        chips.appendChild(b);
      });
      if (p.length > 8) { var s = document.createElement("span"); s.textContent = "+" + (p.length - 8) + " more"; chips.appendChild(s); }
      var n = scope === "hosts" ? p.length : total;
      save.disabled = scope === "hosts" && !p.length;
      save.textContent = scope === "hosts" && !p.length ? "Choose at least one " + one : scope === "hosts" ? "Save mark for " + n + " " + (n === 1 ? one : many) : "Save mark for all " + many;
    }
    form.addEventListener("change", update);
    q.addEventListener("input", update);
    form.querySelector("[data-mh-all]").addEventListener("click", function () {
      rows.forEach(function (r) { if (!r.classList.contains("hide")) r.querySelector("input").checked = true; }); update();
    });
    form.querySelector("[data-mh-none]").addEventListener("click", function () {
      rows.forEach(function (r) { r.querySelector("input").checked = false; }); update();
    });
    update();
  });
})();
// link from the large window of the current state to the form for a new mark
if (location.hash === "#mark") { var mark = document.getElementById("mark"); if (mark) { mark.open = true; mark.scrollIntoView(); } }
// evidence of an entry: open and close the row below it, copy the text
document.addEventListener("click", function (e) {
  var b = e.target.closest(".evb"), c = e.target.closest("[data-copy]");
  if (b) {
    var row = document.getElementById(b.getAttribute("aria-controls"));
    row.hidden = !row.hidden;
    b.setAttribute("aria-expanded", String(!row.hidden));
    b.closest("tr").classList.toggle("evopen", !row.hidden);
  } else if (c) {
    var pre = c.closest(".ev").querySelector("pre");
    var said = function (t) { c.textContent = t; setTimeout(function () { c.textContent = "Copy"; }, 1500); };
    var pick = function () {                           // no clipboard without HTTPS: select the text instead
      var s = window.getSelection(); s.removeAllRanges(); var r = document.createRange(); r.selectNodeContents(pre); s.addRange(r); said("Selected");
    };
    if (navigator.clipboard) navigator.clipboard.writeText(pre.textContent).then(function () { said("Copied"); }, pick);
    else pick();
  }
});
