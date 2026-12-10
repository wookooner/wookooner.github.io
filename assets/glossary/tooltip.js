/*
 * Hover cards for glossary terms inside posts.
 * - [[wikilinks]] (converted at build time to a.gl-link) always get a card.
 * - Otherwise the first occurrence of each known alias (>= 3 chars, case-sensitive,
 *   not glued to [A-Za-z0-9_]) is underlined: in text, and in inline `code` that equals an alias.
 * - Never inside links, headings, code blocks, pre, or plain quotes (citations); Chirpy prompt boxes are kept.
 * - Each marked term carries its kind color (--gl-c) so the underline tells the kind at a glance.
 * Data: /assets/glossary.json (built by _plugins/glossary.rb).
 * Unit tests: node --test tools/test/
 */
(function () {
  "use strict";

  var MIN_ALIAS = 3;
  var WORD = "A-Za-z0-9_";

  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

  /** {regex, byAlias}: aliases longest-first so a longer name wins over one it contains. */
  function buildMatcher(terms) {
    var byAlias = Object.create(null);
    (terms || []).forEach(function (t) {
      if (t.autolink === false) return;
      (t.aliases || []).forEach(function (a) {
        if (typeof a === "string" && a.length >= MIN_ALIAS && !(a in byAlias)) byAlias[a] = t;
      });
    });
    var keys = Object.keys(byAlias).sort(function (a, b) { return b.length - a.length; });
    var regex = keys.length
      ? new RegExp("(?<![" + WORD + "])(?:" + keys.map(escapeRe).join("|") + ")(?![" + WORD + "])", "g")
      : null;
    return { regex: regex, byAlias: byAlias };
  }

  /** First occurrences in `text` of terms not yet in `seen` (which is updated). */
  function findMatches(text, matcher, seen) {
    var out = [];
    if (!matcher.regex) return out;
    matcher.regex.lastIndex = 0;
    var m;
    while ((m = matcher.regex.exec(text))) {
      var term = matcher.byAlias[m[0]];
      if (!seen.has(term.id)) {
        seen.add(term.id);
        out.push({ start: m.index, end: m.index + m[0].length, term: term });
      }
    }
    return out;
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { buildMatcher: buildMatcher, findMatches: findMatches };
  }
  if (typeof document === "undefined") return;

  var me = document.currentScript;
  var SKIP = "a, pre, h1, h2, h3, h4, h5, h6, script, style, button, cite, .highlight, .gl-term, .gl-missing, " +
    "blockquote:not([class*='prompt-'])";

  function codeText(el) { return (el.querySelector(".rouge-code") || el).textContent.trim(); }

  function markTerms(root, matcher, kinds) {
    var seen = new Set();
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode: function (n) {
        if (n.nodeType === 3) return NodeFilter.FILTER_ACCEPT;
        if (n.matches(SKIP)) return NodeFilter.FILTER_REJECT;
        if (n.tagName === "CODE") return NodeFilter.FILTER_ACCEPT;
        return NodeFilter.FILTER_SKIP;
      },
    });
    var work = [];
    for (var n = walker.nextNode(); n; n = walker.nextNode()) {
      if (n.nodeType === 1) {
        var t = matcher.byAlias[codeText(n)];
        if (t && !seen.has(t.id)) { seen.add(t.id); work.push({ code: n, term: t }); }
        continue;
      }
      if (n.parentElement && n.parentElement.closest("code")) continue;
      var found = findMatches(n.nodeValue, matcher, seen);
      if (found.length) work.push({ text: n, found: found });
    }
    work.forEach(function (w) {
      if (w.code) return decorate(w.code, w.term, kinds);
      var frag = document.createDocumentFragment();
      var s = w.text.nodeValue;
      var pos = 0;
      w.found.forEach(function (f) {
        frag.appendChild(document.createTextNode(s.slice(pos, f.start)));
        var span = document.createElement("span");
        span.textContent = s.slice(f.start, f.end);
        decorate(span, f.term, kinds);
        frag.appendChild(span);
        pos = f.end;
      });
      frag.appendChild(document.createTextNode(s.slice(pos)));
      w.text.parentNode.replaceChild(frag, w.text);
    });
  }

  function decorate(el, term, kinds) {
    var kind = kinds[term.kind];
    el.classList.add("gl-term");
    if (kind && kind.color) el.style.setProperty("--gl-c", kind.color);
    el.setAttribute("data-gl", term.id);
    el.setAttribute("tabindex", "0");
  }

  function setupCard(byId, kinds, glossaryUrl) {
    var card = document.createElement("div");
    card.className = "gl-card";
    card.id = "gl-card";
    card.setAttribute("role", "tooltip");
    card.hidden = true;
    document.body.appendChild(card);
    var current = null;
    var hideTimer = null;

    function el(tag, cls, text) {
      var e = document.createElement(tag);
      if (cls) e.className = cls;
      if (text) e.textContent = text;
      return e;
    }

    function metaLine(cls, icon, label, text) {
      var p = el("p", cls);
      var i = el("i", "fas " + icon);
      i.setAttribute("aria-hidden", "true");
      p.appendChild(i);
      p.appendChild(el("span", "gl-sr", label));
      p.appendChild(el("span", null, text));
      return p;
    }

    function fill(term) {
      card.textContent = "";
      var kind = kinds[term.kind] || {};
      card.style.setProperty("--gl-c", kind.color || "");
      card.appendChild(el("div", "gl-card-kind", term.kind_label));
      card.appendChild(el("div", "gl-card-title", term.title));
      if (term.ko && term.ko !== term.title) card.appendChild(el("div", "gl-card-ko", term.ko));
      card.appendChild(el("p", "gl-card-summary", term.summary));
      var meta = el("div", "gl-card-meta");
      if (term.path && term.path.length) meta.appendChild(metaLine("gl-card-path", "fa-folder-tree", "분류: ", term.path.join(" › ")));
      if (term.defined_in) meta.appendChild(metaLine("gl-card-defined", "fa-file-code", "정의 위치: ", term.defined_in));
      if (meta.childNodes.length) card.appendChild(meta);
      var foot = el("div", "gl-card-foot");
      var more = el("a", "gl-card-more", "용어집에서 열기");
      more.href = glossaryUrl + "#" + encodeURIComponent(term.id);
      foot.appendChild(more);
      card.appendChild(foot);
    }

    function place(target) {
      var r = target.getBoundingClientRect();
      card.style.left = "0px";
      card.style.top = "0px";
      var cw = card.offsetWidth;
      var ch = card.offsetHeight;
      var margin = 8;
      var left = Math.min(Math.max(margin, r.left), document.documentElement.clientWidth - cw - margin);
      var below = r.bottom + 6;
      var top = below + ch > window.innerHeight && r.top - ch - 6 > 0 ? r.top - ch - 6 : below;
      card.style.left = left + window.scrollX + "px";
      card.style.top = top + window.scrollY + "px";
    }

    function show(target) {
      var term = byId[target.getAttribute("data-gl")];
      if (!term) return;
      clearTimeout(hideTimer);
      if (current && current !== target) current.removeAttribute("aria-describedby");
      current = target;
      fill(term);
      card.hidden = false;
      place(target);
      target.setAttribute("aria-describedby", "gl-card");
    }

    function hide() {
      card.hidden = true;
      if (current) current.removeAttribute("aria-describedby");
      current = null;
    }

    function hideSoon() { clearTimeout(hideTimer); hideTimer = setTimeout(hide, 150); }

    function trigger(ev) { return ev.target.closest && ev.target.closest(".gl-term, a.gl-link[data-gl]"); }

    document.addEventListener("mouseover", function (ev) { var t = trigger(ev); if (t) show(t); });
    document.addEventListener("mouseout", function (ev) { if (trigger(ev)) hideSoon(); });
    document.addEventListener("focusin", function (ev) { var t = trigger(ev); if (t) show(t); });
    document.addEventListener("focusout", function (ev) { if (trigger(ev)) hideSoon(); });
    card.addEventListener("mouseover", function () { clearTimeout(hideTimer); });
    card.addEventListener("mouseout", hideSoon);
    document.addEventListener("keydown", function (ev) { if (ev.key === "Escape") hide(); });
    document.addEventListener("click", function (ev) {
      // A tap fires mouseover and focusin before click, so the card is already open here:
      // opening (not toggling) keeps the first tap from closing it again.
      var t = ev.target.closest && ev.target.closest(".gl-term");
      if (t) { show(t); return; }
      if (!card.contains(ev.target)) hide();
    });
    window.addEventListener("resize", hide);
  }

  function init() {
    var root = document.querySelector("article .content");
    if (!root || !me || !window.fetch) return;
    fetch(me.getAttribute("data-index"))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data || !data.terms) return;
        var byId = {};
        data.terms.forEach(function (t) { byId[t.id] = t; });
        markTerms(root, buildMatcher(data.terms), data.kinds || {});
        setupCard(byId, data.kinds || {}, me.getAttribute("data-glossary") || "/glossary/");
      })
      .catch(function () { /* the post reads fine without cards */ });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
