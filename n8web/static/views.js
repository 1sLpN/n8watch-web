// Edit panel of a view: preview on every change. Saving works without this script; the server checks everything again.
(function () {
  document.querySelectorAll("form[data-ask]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!window.confirm(f.dataset.ask)) e.preventDefault(); });
  });
  var form = document.querySelector("form[data-view]");
  if (!form) return;
  var KEY = "n8view-scroll", side = document.querySelector(".vedit");
  function items() { return Array.prototype.slice.call(form.querySelectorAll("[data-pos]")); }
  function number() {
    var li = items();
    li.forEach(function (x, i) {
      x.querySelector("input[type=number]").value = i + 1;
      x.querySelector("[data-up]").disabled = i === 0;
      x.querySelector("[data-down]").disabled = i === li.length - 1;
    });
  }
  function dim() {
    var src = form.querySelector("input[name=src]:checked").value;
    form.querySelectorAll("[data-src]").forEach(function (x) { x.classList.toggle("dim", x.dataset.src !== src); });
  }
  function preview() {
    var q = new URLSearchParams(new FormData(form));
    q.delete("csrf"); q.delete("id");                       // the token never goes into an address
    q.set("v", form.dataset.view); q.set("edit", form.dataset.view === "new" ? "1" : "2");
    try { sessionStorage.setItem(KEY, JSON.stringify([window.scrollY, side.scrollTop])); } catch (e) { /* only the scroll position */ }
    window.location.replace("/?" + q.toString());
  }
  items().forEach(function (x) {
    x.querySelector("input[type=number]").hidden = true;
    x.querySelector(".vmove").hidden = false;
    x.querySelector("[data-up]").addEventListener("click", function () { x.parentNode.insertBefore(x, x.previousElementSibling); number(); preview(); });
    x.querySelector("[data-down]").addEventListener("click", function () { x.parentNode.insertBefore(x.nextElementSibling, x); number(); preview(); });
  });
  number(); dim();
  form.addEventListener("change", function (e) {
    var n = e.target.name;
    if (n === "topic") form.querySelector("input[name=src][value=topic]").checked = true;
    if (n === "profile") form.querySelector("input[name=src][value=profile]").checked = true;
    dim();
    if (n !== "name" && n !== "who" && n !== "start") preview();
  });
  try {
    var pos = JSON.parse(sessionStorage.getItem(KEY) || "null");
    sessionStorage.removeItem(KEY);
    if (pos) { window.scrollTo(0, pos[0]); side.scrollTop = pos[1]; }
  } catch (e) { /* no stored position */ }
})();
