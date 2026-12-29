// "Active checks" and "Scan profiles": live preview. Saving works without this script; the server decides everything again.
(function () {
  function all(root, s) { return Array.prototype.slice.call(root.querySelectorAll(s)); }
  document.querySelectorAll(".js-only").forEach(function (x) { x.hidden = false; });

  // steps the checks need – same rule as selection.steps() on the scanner
  function stepsOf(needs, order, full, hosts) {
    var set = {};
    needs.forEach(function (n) { n.split(" ").forEach(function (s) { if (s) set[s] = 1; }); });
    if (set.tcp || set.udp || set.snmp || set.mssql) set.smb = 1;
    if (full) { set.discovery = set.tcp = set.smb = 1; }
    else if (Object.keys(set).length && !hosts) set.discovery = 1;
    return order.filter(function (s) { return set[s]; });
  }
  function draw(box, order, on, showAll) {
    box.textContent = "";
    order.forEach(function (s) {
      if (!showAll && on.indexOf(s) < 0) return;
      var e = document.createElement("span");
      e.className = "step" + (on.indexOf(s) < 0 ? " no" : "");
      e.textContent = s;
      box.appendChild(e);
    });
  }

  // ---- active checks -----------------------------------------------------------------------------------
  var form = document.querySelector("form[data-checks]");
  if (form) (function () {
    var rows = all(form, "[data-row]"), auto = rows.filter(function (r) { return r.dataset.kind !== "manual"; });
    var whys = form.querySelector("[data-whys]"), reason = form.querySelector("input[name=reason]"), save = form.querySelector("[data-save]");
    var stepBox = form.querySelector("[data-steps]"), order = stepBox.dataset.steps.split(" "), show = "", q = form.querySelector("[data-q]");
    function box(r) { return r.querySelector("input[name=on]"); }
    function why(id, text) {
      if (!whys) return;
      var old = whys.querySelector('[name="why_' + id + '"]');
      if (old) old.remove();
      if (text) { var i = document.createElement("input"); i.type = "hidden"; i.name = "why_" + id; i.value = text; whys.appendChild(i); }
    }
    function whyOf(id) { var i = whys && whys.querySelector('[name="why_' + id + '"]'); return i ? i.value : ""; }
    function update() {
      var on = auto.filter(function (r) { return box(r).checked; }), lost = 0, need = false, changed = false, careOpen = false;
      var list = form.querySelector("[data-newoff-list]"), n = 0;
      list.textContent = "";
      auto.forEach(function (r) {
        var c = box(r).checked, was = r.dataset.was === "1", id = r.dataset.row, care = r.querySelector("[data-care]");
        r.classList.toggle("off", !c);
        if (!c && r.dataset.open === "1") lost++;
        if (c !== was) changed = true;
        if (c) why(id, "");
        if (care) {
          care.hidden = !(c && !was);
          if (care.hidden) care.querySelector("input").checked = false;
          else if (!care.querySelector("input").checked) careOpen = true;
        }
        if (was && !c) {
          n++;
          var w = whyOf(id), d = document.createElement("div"), s = document.createElement("span"), t = document.createElement("div");
          s.className = "mono small"; s.textContent = id;
          t.className = "why" + (w ? "" : " wasopen"); t.textContent = w || reason.value.trim() || "reason still missing";
          if (!w) { need = true; if (reason.value.trim().length >= 5) t.classList.remove("wasopen"); }
          d.appendChild(s); d.appendChild(document.createTextNode(" " + r.dataset.title)); d.appendChild(t); list.appendChild(d);
        }
      });
      all(document, "[data-n-on]").forEach(function (x) { x.textContent = on.length; });
      document.querySelector("[data-n-off]").textContent = auto.length - on.length;
      form.querySelector("[data-n-open]").textContent = lost;
      form.querySelector("[data-newoff]").hidden = !n;
      var st = stepsOf(on.map(function (r) { return r.dataset.needs; }), order, true, false), gone = order.length - st.length;
      draw(stepBox, order, st, true);
      form.querySelector("[data-stepnote]").textContent = gone ? "Struck-through steps are left out, so the full scan gets shorter." : "All steps are still needed.";
      if (save) {
        form.querySelector("[data-reason]").hidden = !need;
        form.querySelector("[data-acts]").hidden = !changed;
        save.disabled = careOpen || !on.length || (need && reason.value.trim().length < 5);
      }
      all(form, "[data-topic]").forEach(function (t) {
        var b = all(t, "input[name=on]"), c = b.filter(function (x) { return x.checked; }).length, a = t.querySelector("[data-all]");
        t.querySelector("[data-cnt]").textContent = c + "/" + b.length;
        // the checks that need care are switched on one by one, never with their group
        var plain = b.filter(function (x) { return x.closest("[data-row]").dataset.kind !== "care" && !(x.disabled && !a.disabled); });
        var pc = plain.filter(function (x) { return x.checked; }).length;
        a.checked = plain.length > 0 && pc === plain.length; a.indeterminate = pc > 0 && pc < plain.length;
      });
      filter();
    }
    function filter() {
      var term = q.value.trim().toLowerCase(), any = false;
      all(form, "[data-topic]").forEach(function (t) {
        var vis = 0;
        all(t, "[data-row]").forEach(function (r) {
          var k = r.dataset.kind, b = box(r);
          var ok = (!term || r.dataset.text.toLowerCase().indexOf(term) >= 0) &&
            (!show || (show === "off" ? b && !b.checked : k === show));
          r.classList.toggle("hide", !ok); if (ok) vis++;
        });
        t.classList.toggle("hide", !vis); any = any || vis;
      });
      form.querySelector("[data-none]").classList.toggle("hide", !!any);
    }
    form.addEventListener("change", function (e) {
      if (e.target.matches("[data-all]")) {
        all(e.target.closest("[data-topic]"), "input[name=on]").forEach(function (b) {
          if (!b.disabled && (b.closest("[data-row]").dataset.kind !== "care" || !e.target.checked)) b.checked = e.target.checked;
        });
      }
      update();
    });
    if (reason) reason.addEventListener("input", update);
    q.addEventListener("input", filter);
    q.addEventListener("keydown", function (e) { if (e.key === "Enter") e.preventDefault(); });
    all(form, "[data-show]").forEach(function (b) {
      b.addEventListener("click", function () {
        show = b.dataset.show;
        all(form, "[data-show]").forEach(function (o) { o.classList.toggle("on", o === b); });
        filter();
      });
    });
    all(form, "[data-fold]").forEach(function (b) {
      b.addEventListener("click", function () {
        var body = b.closest("[data-topic]").querySelector("[data-body]");
        body.hidden = !body.hidden;
        b.setAttribute("aria-expanded", body.hidden ? "false" : "true"); b.textContent = body.hidden ? "▸" : "▾";
      });
    });
    all(form, "[data-leave]").forEach(function (b) {
      b.addEventListener("click", function () { box(b.closest("[data-row]")).checked = false; update(); });
    });
    all(form, "[data-tpl]").forEach(function (a) {
      a.addEventListener("click", function (e) {
        e.preventDefault();
        var on = a.dataset.tpl.split(" ");
        auto.forEach(function (r) {
          var b = box(r), id = r.dataset.row;
          if (b.disabled) return;
          b.checked = on.indexOf(id) >= 0;
          why(id, b.checked ? "" : a.dataset.why);
        });
        update();
      });
    });
    all(document, "[data-sug]").forEach(function (a) {
      a.addEventListener("click", function (e) {
        var r = form.querySelector('[data-row="' + a.dataset.sug + '"]');
        if (!r) return;
        e.preventDefault();
        box(r).checked = a.dataset.to === "1";
        why(a.dataset.sug, a.dataset.to === "1" ? "" : a.dataset.why);
        update();
        r.scrollIntoView({ block: "center" });
      });
    });
    update();
  })();

  // ---- scan profile ------------------------------------------------------------------------------------
  var pf = document.querySelector("form[data-profile]");
  if (pf) (function () {
    var rows = all(pf, ".mh-row"), box = pf.querySelector("[data-steps]"), order = box.dataset.steps.split(" ");
    var hostSteps = pf.dataset.hoststeps.split(" "), busy = JSON.parse(pf.dataset.busy || "[]"), q = pf.querySelector("[data-q]");
    function val(n) { var i = pf.querySelector("input[name=" + n + "]:checked"); return i ? i.value : ""; }
    function mins(t) { return +t.slice(0, 2) * 60 + +t.slice(3, 5); }
    function update() {
      var on = rows.filter(function (r) { var i = r.querySelector("input"); return i.checked && !r.classList.contains("dis"); });
      var hosts = val("where") === "hosts", sched = val("schedule"), time = pf.querySelector("input[name=time]").value;
      var st = stepsOf(on.map(function (r) { return r.dataset.needs; }), order, false, hosts);
      draw(box, order, st, false);
      var bad = hosts ? st.filter(function (s) { return hostSteps.indexOf(s) < 0; }) : [];
      pf.querySelector("[data-stepwarn]").textContent = bad.length ? "Not possible for single hosts: " + bad.join(", ") + ". Leave these checks out or scan the whole scope." : "";
      pf.querySelector("[data-count]").textContent = on.length + " selected";
      pf.querySelector("[data-hosts]").hidden = !hosts;
      pf.querySelector("[data-when]").hidden = sched === "none";
      pf.querySelector("[data-day]").hidden = sched !== "weekly";
      var day = +pf.querySelector("select[name=day]").value;
      function runs(d) { return sched === "daily" || (sched === "weekdays" && d < 5) || (sched === "weekly" && d === day); }
      var over = sched === "none" || !time ? [] : busy.filter(function (b) { return b.days.some(runs) && Math.abs(mins(b.time) - mins(time)) < 60; });
      pf.querySelector("[data-over]").textContent = over.length ? "Overlaps with " + over.map(function (b) { return b.name + " (" + b.time + ")"; }).join(", ") +
        ". It waits until the other scan has finished." : "";
      all(pf, "button[data-topic]").forEach(function (b) {
        var t = rows.filter(function (r) { return r.dataset.topic === b.dataset.topic && !r.classList.contains("dis"); });
        b.classList.toggle("on", t.length > 0 && t.every(function (r) { return r.querySelector("input").checked; }));
      });
    }
    all(pf, "button[data-topic]").forEach(function (b) {
      b.addEventListener("click", function () {
        var to = !b.classList.contains("on");
        rows.forEach(function (r) { if (r.dataset.topic === b.dataset.topic && !r.classList.contains("dis")) r.querySelector("input").checked = to; });
        update();
      });
    });
    q.addEventListener("input", function () {
      var t = q.value.trim().toLowerCase();
      rows.forEach(function (r) { r.classList.toggle("hide", !!t && r.dataset.text.toLowerCase().indexOf(t) < 0); });
    });
    q.addEventListener("keydown", function (e) { if (e.key === "Enter") e.preventDefault(); });
    pf.addEventListener("change", update);
    update();
  })();
  // ---- report by e-mail: which day ---------------------------------------------------------------------
  var rf = document.querySelector("form[data-report]");
  if (rf) (function () {
    function update() {
      var i = rf.querySelector("input[name=cycle]:checked"), c = i ? i.value : "";
      rf.querySelector("[data-day]").hidden = c === "daily" || c === "weekdays";
      rf.querySelector("[data-dayname]").textContent = c === "monthly" ? "On the first" : "Day";
    }
    rf.addEventListener("change", update);
    update();
  })();
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); });
  });
})();
