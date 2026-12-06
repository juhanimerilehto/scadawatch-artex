// Live updates: when the run changes, re-fetch this page and swap <main>.
// The server renders and escapes everything; no target content is evaluated.
(function () {
  if (!window.EventSource) return;
  var timer = null;
  function refresh() {
    timer = null;
    fetch(location.href, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (html) {
        if (!html) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        var fresh = doc.querySelector("main"), cur = document.querySelector("main");
        if (fresh && cur) {
          var y = window.scrollY;
          cur.replaceWith(fresh);
          window.scrollTo(0, y);
        }
      })
      .catch(function () {});
  }
  var es = new EventSource("/events");
  es.addEventListener("update", function () {
    if (!timer) timer = setTimeout(refresh, 400);
  });
})();
