/*
 * View helpers for the trace viewer (/kernel-map/trace/, kernel-map-trace.html). No DOM.
 * Turns trace.js results into the step × instance grid, keeps the selection in the URL hash,
 * and builds links to Microsoft Learn and to the map viewer.
 * Design: docs/kernel-map/TRACE-UI.md. Tests: tools/test/kernel-trace-view.test.cjs.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.KernelTraceView = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var CTX_KEYS = ["mode", "prev", "thread", "process", "irql"];
  var TWO_SIDED = { capture: 1, copyout: 1, map: 1, resolve: 1 };
  var TO_CALLEE = { pass: 1, "return": 1 };

  function list(v) { return v == null ? [] : Array.isArray(v) ? v : [v]; }
  function inVariant(x, v) { return !x.only || list(x.only).indexOf(v) >= 0; }
  function variantsOf(def) { return list(def.variants).length ? list(def.variants) : [{ id: "default", label: "기본" }]; }

  // who controls a value, as a colour family: user · kernel · config · device
  function family(origin) {
    if (/^U\./.test(origin || "")) return "user";
    if (origin === "CFG") return "config";
    if (origin === "HW") return "device";
    return "kernel";
  }

  // instances an op touches, with the role each plays (same order as trace.js opTargets)
  function targets(op) {
    var out = list(op.what).map(function (t) { return { id: t, role: "what" }; });
    if (op.from) out.push({ id: op.from, role: "from" });
    if (op.to && !TO_CALLEE[op.op]) out.push({ id: op.to, role: "to" });
    if (op.into) out.push({ id: op.into, role: "into" });
    return out;
  }

  // colour groups for op verbs (RESEARCH.md 2.4): lifecycle up/down, checks, transforms, access, hand-over, sync
  var OP_GROUP = {
    create: "up", open: "up", ref: "up", register: "up", acquire: "up", lock: "up", queue: "up", map: "xform",
    free: "down", close: "down", deref: "down", unregister: "down", release: "down", unlock: "down", unmap: "down", dequeue: "down", run: "down",
    probe: "check", check: "check",
    capture: "xform", resolve: "xform", copyout: "xform", zero: "xform", restrict: "xform",
    read: "read", write: "write",
    put: "flow", pass: "flow", "return": "flow",
    wait: "sync", signal: "sync",
  };
  function opGroup(op) { return OP_GROUP[op.op] || "other"; }
  // boundary codes by what changes there
  var CROSS_GROUP = { B1: "mode", B5: "mode", B3: "dispatch", B4: "dispatch", B6: "context", B7: "device", B8: "config", B10: "callback", DATA: "data" };
  function crossGroup(code) { return CROSS_GROUP[code] || "other"; }
  // context values worth colouring: who the request came from, and contexts where user addresses are not safe
  function ctxTone(key, val) {
    if (key === "mode" || key === "prev") return val === "user" ? "user" : "kernel";
    if ((key === "thread" || key === "process") && val === "arbitrary") return "risk";
    if (key === "irql") return val === "DIRQL" ? "high" : val === "DISPATCH" ? "risk" : null;
    return null;
  }

  // short label for an op as seen from one instance's column
  function opText(op, inst) {
    var o = op.op;
    if (TWO_SIDED[o]) {
      var s = op.from === inst ? o + " →" + op.to : op.to === inst ? o + " ←" + op.from : o;
      return o === "resolve" && op.mode ? s + " (" + op.mode + ")" : s;
    }
    if (o === "put") return op.into === inst ? "put ←" + list(op.what).join(",") : "put →" + op.into;
    if (TO_CALLEE[o]) return o + " →" + op.to;
    if (o === "check") return "check." + op.kind;
    return o;
  }

  // step × instance grid for one analyzed variant; cmp = trace.compare(def, A.variant, other)
  function grid(A, cmp) {
    var stepIndex = {};
    A.steps.forEach(function (s) { stepIndex[s.id] = s.index; });
    var declOrder = Object.keys(A.trace.instances || {});
    var columns = Object.keys(A.instances).map(function (k) {
      var x = A.instances[k], idx = x.timeline.map(function (e) { return e.index; });
      return {
        id: k, label: x.decl.label || x.decl.node || k, origin: x.origin, family: family(x.origin), node: x.decl.node || null,
        first: idx.length ? Math.min.apply(null, idx) : null, last: idx.length ? Math.max.apply(null, idx) : null,
        freed: x.freed ? stepIndex[x.freed] : null, live: x.taint.live ? x.taint.liveBasis || "origin" : null,
      };
    }).filter(function (c) { return c.first !== null; });
    columns.sort(function (a, b) { return a.first - b.first || declOrder.indexOf(a.id) - declOrder.indexOf(b.id); });

    var diffRows = {};
    if (cmp) cmp.steps.forEach(function (r) { diffRows[r.id] = r; });
    var key = function (op) { return JSON.stringify(op); };

    var prevCtx = null;
    var rows = A.steps.map(function (s) {
      var changed = CTX_KEYS.filter(function (k) {
        return prevCtx ? prevCtx[k] !== s.ctx[k] : s.ctx[k] != null;
      });
      prevCtx = s.ctx;
      var d = diffRows[s.id], onlyA = d ? d.onlyA.map(key) : [];
      var cells = {};
      s.ops.forEach(function (op, j) {
        targets(op).forEach(function (t) {
          if (!A.instances[t.id]) return;
          (cells[t.id] = cells[t.id] || []).push({
            op: op, role: t.role, j: j, text: opText(op, t.id),
            flags: A.flags.filter(function (f) { return f.step === s.id && f.op === j && f.instance === t.id; }).map(function (f) { return f.code; }),
            diff: cmp ? (onlyA.indexOf(key(op)) >= 0 ? "A" : null) : null,
          });
        });
      });
      return {
        id: s.id, index: s.index, "do": s["do"], by: s.by, ctx: s.ctx, changed: changed, ctl: s.ctl,
        control: s.crossings.filter(function (c) { return c.kind === "control"; }),
        data: s.crossings.filter(function (c) { return c.kind === "data"; }),
        flags: s.flags, cells: cells, onlyB: d ? d.onlyB : [],
      };
    });
    return { columns: columns, rows: rows };
  }

  // selection state in the hash: #t=ioctl&v=neither&s=handle&i=inbuf&c=buffered
  var HASH = { t: "trace", v: "variant", s: "step", i: "instance", c: "cmp" };
  function parseHash(str) {
    var out = { trace: null, variant: null, step: null, instance: null, cmp: null };
    String(str || "").replace(/^#/, "").split("&").forEach(function (kv) {
      var i = kv.indexOf("="); if (i < 0) return;
      var k = HASH[kv.slice(0, i)]; if (!k) return;
      try { out[k] = decodeURIComponent(kv.slice(i + 1)) || null; } catch (e) { out[k] = null; }
    });
    return out;
  }
  function formatHash(st) {
    return "#" + Object.keys(HASH).filter(function (k) { return st[HASH[k]]; }).map(function (k) {
      return k + "=" + encodeURIComponent(st[HASH[k]]);
    }).join("&");
  }
  // drop ids the data does not have (in that variant); fall back to the first trace and variant
  function normalize(st, defs) {
    defs = list(defs);
    var def = defs.filter(function (d) { return d.id === st.trace; })[0] || defs[0];
    if (!def) return { trace: null, variant: null, step: null, instance: null, cmp: null };
    var vs = variantsOf(def).map(function (v) { return v.id; });
    var v = vs.indexOf(st.variant) >= 0 ? st.variant : vs[0];
    var step = list(def.steps).some(function (s) { return s.id === st.step && inVariant(s, v); }) ? st.step : null;
    var inst = def.instances && def.instances[st.instance] && inVariant(def.instances[st.instance], v) ? st.instance : null;
    var cmp = st.cmp && st.cmp !== v && vs.indexOf(st.cmp) >= 0 ? st.cmp : null;
    return { trace: def.id, variant: v, step: step, instance: inst, cmp: cmp };
  }

  // official page a fact was read from: wdm/nf-wdm-x.md → Learn DDI page (same rule as kernel-map.html)
  function learnUrl(src) {
    if (/^https?:\/\//.test(src)) return src;
    var p = String(src).replace(/\.md$/, ""), h = p.split("/")[0];
    if (h === "win32") return "https://learn.microsoft.com/en-us/windows/win32/api/" + p.slice(6);
    return "https://learn.microsoft.com/en-us/windows-hardware/drivers/" + (/^(wdm|ntddk|ntifs|fltkernel)$/.test(h) ? "ddi/" : "") + p;
  }
  // the map viewer resolves names in its hash (lookup.resolve)
  function mapUrl(base, name) { return base + "#" + encodeURIComponent(name); }

  return {
    CTX_KEYS: CTX_KEYS, family: family, targets: targets, opText: opText, grid: grid,
    opGroup: opGroup, crossGroup: crossGroup, ctxTone: ctxTone,
    parseHash: parseHash, formatHash: formatHash, normalize: normalize, learnUrl: learnUrl, mapUrl: mapUrl,
  };
});
