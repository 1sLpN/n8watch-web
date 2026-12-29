// Table filters: <input type="search" data-filter="tbl"> and <button class="chip" data-for="tbl" data-val="OPEN">.
// Rows carry data-status / data-text. No inline scripts (CSP script-src 'self').
(function () {
  function apply(id) {
    var tbl = document.getElementById(id);
    if (!tbl) return;
    var inp = document.querySelector('input[data-filter="' + id + '"]');
    var term = inp ? inp.value.trim().toLowerCase() : "";
    var on = Array.prototype.map.call(document.querySelectorAll('.chip.on[data-for="' + id + '"]'), function (c) { return c.dataset.val; });
    var shown = 0;
    tbl.querySelectorAll("tbody tr").forEach(function (tr) {
      var st = (tr.dataset.status || "").split(" ");
      var okS = !on.length || on.some(function (v) { return st.indexOf(v) >= 0; });
      var okT = !term || (tr.dataset.text || tr.textContent).toLowerCase().indexOf(term) >= 0;
      tr.classList.toggle("hide", !(okS && okT));
      if (okS && okT) shown++;
    });
    var c = document.querySelector('[data-count="' + id + '"]');
    if (c) c.textContent = shown;
  }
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
    var total = rows.length;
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
      save.textContent = scope === "hosts" && !p.length ? "Choose at least one host" : scope === "hosts" ? "Save mark for " + n + " host" + (n === 1 ? "" : "s") : "Save mark for all hosts";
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
