// Menu groups: open on hover, click, touch and keyboard; Escape or leaving closes them. Without this script CSS does it.
(function () {
  var groups = Array.prototype.slice.call(document.querySelectorAll(".ng"));
  document.documentElement.classList.add("navjs");
  function set(g, open) {
    g.classList.toggle("open", open);
    g.querySelector(".nl").setAttribute("aria-expanded", open ? "true" : "false");
    if (open) groups.forEach(function (o) { if (o !== g) set(o, false); });
  }
  groups.forEach(function (g) {
    var btn = g.querySelector(".nl"), links = g.querySelectorAll(".nm a"), timer = null;
    g.addEventListener("pointerenter", function (e) { if (e.pointerType === "mouse") { clearTimeout(timer); set(g, true); } });
    g.addEventListener("pointerleave", function (e) {
      if (e.pointerType === "mouse") timer = setTimeout(function () { set(g, false); }, 150);
    });
    btn.addEventListener("click", function (e) {
      // the mouse has already opened it by hovering: a click must not close it again
      if (e.detail && e.pointerType === "mouse") { set(g, true); return; }
      set(g, !g.classList.contains("open"));
    });
    g.addEventListener("keydown", function (e) {
      var i = Array.prototype.indexOf.call(links, document.activeElement);
      if (e.key === "Escape") { set(g, false); btn.focus(); }
      else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        set(g, true);
        links[e.key === "ArrowDown" ? Math.min(i + 1, links.length - 1) : Math.max(i - 1, 0)].focus();
      }
    });
    g.addEventListener("focusout", function (e) { if (e.relatedTarget && !g.contains(e.relatedTarget)) set(g, false); });
  });
  document.addEventListener("click", function (e) {
    groups.forEach(function (g) { if (!g.contains(e.target)) set(g, false); });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") groups.forEach(function (g) { set(g, false); });
  });
})();
