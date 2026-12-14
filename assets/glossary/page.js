/*
 * Glossary tab (/glossary/): tree selection by #hash, search, kind filter.
 * The page is complete static HTML; without this script every entry is simply listed.
 * Unit tests: node --test tools/test/
 */
(function () {
  "use strict";

  /** True when every whitespace-separated word of `query` occurs in `haystack` (case-insensitive). */
  function matchText(haystack, query) {
    var words = String(query || "").toLowerCase().split(/\s+/).filter(Boolean);
    var text = String(haystack || "").toLowerCase();
    return words.every(function (w) { return text.indexOf(w) !== -1; });
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { matchText: matchText };
  }
  if (typeof document === "undefined") return;

  function init() {
    var app = document.getElementById("gl-app");
    if (!app) return;
    app.classList.add("gl-js");

    var search = document.getElementById("gl-search");
    var intro = document.getElementById("gl-intro");
    var noResult = app.querySelector(".gl-no-result");
    var links = Array.prototype.slice.call(app.querySelectorAll(".gl-tree-link"));
    var folders = Array.prototype.slice.call(app.querySelectorAll(".gl-tree details"));
    var kindButtons = Array.prototype.slice.call(app.querySelectorAll(".gl-kind-btn"));
    var entries = {};
    Array.prototype.forEach.call(app.querySelectorAll(".gl-entry"), function (e) { entries[e.id] = e; });
    var kind = "";

    // bodies of generated reference notes come from one JSON, fetched the first time one is opened
    var lazyHtml = null;
    function fillLazy(sec) {
      var box = sec && sec.querySelector(".gl-html[data-lazy]");
      if (!box) return;
      if (!lazyHtml) {
        lazyHtml = fetch(app.getAttribute("data-lazy-src")).then(function (r) { return r.json(); });
      }
      lazyHtml.then(function (map) {
        if (map[sec.id] != null) { box.innerHTML = map[sec.id]; box.removeAttribute("data-lazy"); }
      }).catch(function () { lazyHtml = null; box.innerHTML = '<p class="gl-muted">본문을 불러오지 못했습니다. 새로고침해 주세요.</p>'; });
    }

    function select(id, scroll) {
      var target = entries[id] || null;
      fillLazy(target);
      Object.keys(entries).forEach(function (k) { entries[k].hidden = entries[k] !== target; });
      intro.hidden = !!target;
      links.forEach(function (a) {
        var on = a.getAttribute("data-id") === id;
        a.classList.toggle("active", on);
        if (on) {
          a.setAttribute("aria-current", "true");
          for (var p = a.parentElement; p && p !== app; p = p.parentElement) {
            if (p.tagName === "DETAILS") p.open = true;
          }
        } else {
          a.removeAttribute("aria-current");
        }
      });
      if (target && scroll) target.scrollIntoView({ block: "start" });
    }

    function fromHash(scroll) {
      var id = "";
      try { id = decodeURIComponent(location.hash.slice(1)); } catch (e) { id = ""; }
      select(id, scroll);
    }

    function filter() {
      var q = search.value;
      var filtering = q.trim() !== "" || kind !== "";
      var any = false;
      links.forEach(function (a) {
        var ok = (!kind || a.getAttribute("data-kind") === kind) && matchText(a.getAttribute("data-search"), q);
        a.parentElement.hidden = !ok;
        any = any || ok;
      });
      folders.forEach(function (d) {
        var visible = !!d.querySelector("li:not([hidden])");
        d.hidden = !visible;
        if (filtering && visible) d.open = true;
      });
      noResult.hidden = any;
    }

    search.addEventListener("input", filter);
    search.addEventListener("keydown", function (ev) {
      if (ev.key !== "Enter") return;
      var first = links.filter(function (a) { return !a.parentElement.hidden; })[0];
      if (first) location.hash = first.getAttribute("data-id");
    });
    kindButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        kind = btn.getAttribute("data-kind");
        kindButtons.forEach(function (b) { b.setAttribute("aria-pressed", String(b === btn)); });
        filter();
      });
    });
    window.addEventListener("hashchange", function () { fromHash(true); });

    fromHash(false);
    filter();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
