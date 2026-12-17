/*
 * Kernel trace model (no DOM). Turns one documented trace — agents, value/object instances,
 * steps with execution context, and operations — into what a reader needs to follow a request:
 * lifecycles, boundary crossings, where user-controlled data goes, and teaching flags.
 * Data: _data/kernel_trace.yml → /assets/kernel-map/trace.json (_plugins/glossary.rb).
 * Design and sources: docs/kernel-map/RESEARCH.md, schema: docs/kernel-map/TRACE-SCHEMA.md.
 * Independent of the map viewer; node names are resolved only when a resolver is passed in.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.KernelTrace = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // who can control a value (RESEARCH.md 2.3)
  var ORIGINS = {
    "U.val": { ctl: true }, "U.len": { ctl: true }, "U.code": { ctl: true }, "U.name": { ctl: true },
    "U.handle": { ctl: true, handle: true }, "U.ptr": { ctl: true, ptr: true },
    "U.mem": { ctl: true, live: true, user: true },
    "U.via": { ctl: true, indirect: true },
    "K.copy": {}, "K.alias": {}, "K.obj": {}, "K.own": {}, "CFG": { cfg: true }, "HW": { hw: true },
  };
  // operation vocabulary (RESEARCH.md 2.4). life: which counter it moves, on: which argument it moves
  var OPS = {
    create: { life: "life", d: 1 }, free: { life: "life", d: -1 },
    ref: { life: "ref", d: 1 }, deref: { life: "ref", d: -1 },
    open: { life: "handle", d: 1 }, close: { life: "handle", d: -1 },
    acquire: { life: "lock", d: 1 }, release: { life: "lock", d: -1 },
    lock: { life: "pin", d: 1 }, unlock: { life: "pin", d: -1 },
    map: { life: "map", d: 1, on: "to", args: ["from", "to"] }, unmap: { life: "map", d: -1 },
    register: { life: "reg", d: 1 }, unregister: { life: "reg", d: -1 },
    queue: { life: "queue", d: 1 }, dequeue: { life: "queue", d: -1 }, run: { life: "queue", d: -1 },
    read: { access: true }, write: { access: true, writes: true }, zero: { access: true, writes: true },
    restrict: { access: true, writes: true },
    probe: { check: true }, check: { check: true },
    capture: { args: ["from", "to"], reads: true }, copyout: { args: ["from", "to"] },
    resolve: { args: ["from", "to"] },
    put: { args: ["what", "into"] }, pass: { args: ["what", "to"], toNode: true },
    "return": { args: ["what", "to"], toAgent: true },
    signal: {}, wait: {},
  };
  var STATE = {
    create: "생성", free: "해제", ref: "참조 +1", deref: "참조 −1", open: "핸들 +1", close: "핸들 −1",
    acquire: "획득", release: "놓음", lock: "잠김", unlock: "잠금 해제", map: "매핑", unmap: "매핑 해제",
    register: "등록", unregister: "등록 해제", queue: "큐 대기", dequeue: "큐에서 제거", run: "실행됨",
  };
  var CTX = {
    mode: ["user", "kernel"], prev: ["user", "kernel"],
    thread: ["requester", "creator", "arbitrary", "system", "worker"],
    irql: ["PASSIVE", "APC", "DISPATCH", "DIRQL"],
  };
  var PROCESS_SPECIAL = ["arbitrary", "system", "registry"];
  var CTL = ["call", "syscall", "dispatch", "callback", "interrupt", "queue", "return"];
  var CHECK_KINDS = ["len", "access", "type", "owner", "value", "null", "mode"];
  var AGENT_KINDS = ["process", "component", "driver", "device", "system"];
  var ZONES = ["user", "kernel", "device", "config"];
  var BASIS = ["doc", "inferred", "symbol", "book"];

  // teaching flags: each is what an official page says not to do (RESEARCH.md 4.3)
  var RULES = {
    W1: { t: "검증 없는 사용자 메모리 접근", src: ["kernel/errors-in-referencing-user-space-addresses.md"] },
    W2: { t: "같은 사용자 메모리를 두 번 읽음 (double fetch)", src: ["kernel/user-mode-accessors.md", "ifs/tampering-with-data.md"] },
    W3: { t: "요청 프로세스 문맥 밖 또는 높은 IRQL에서 사용자 메모리 접근", src: ["gettingstarted/virtual-address-spaces.md", "kernel/managing-hardware-priorities.md"] },
    W4: { t: "접근 모드 불일치 (사용자 값을 KernelMode로 처리)", src: ["wdm/nf-wdm-obreferenceobjectbyhandle.md", "kernel/previousmode.md"] },
    W5: { t: "수명 불균형 (생성·참조·잠금이 짝 없이 남음)", src: ["kernel/life-cycle-of-an-object.md"] },
    W6: { t: "길이 검사 없는 버퍼 접근", src: ["kernel/failure-to-check-the-size-of-buffers.md"] },
    W7: { t: "사용자 통제 값이 위험 API에 도달", src: ["https://github.com/ucsb-seclab/popkorn-artifact/blob/main/angr_analysis/angr_full_blown.py"] },
    W8: { t: "드라이버가 채우지 않은 출력 버퍼를 사용자에게 복사", src: ["kernel/security-issues-for-i-o-control-codes.md"] },
    W9: { t: "해제 후 사용", src: ["kernel/life-cycle-of-an-object.md"] },
    W10: { t: "핸들 해석 시 객체 타입 검사 없음", src: ["wdm/nf-wdm-obreferenceobjectbyhandle.md"] },
    W11: { t: "잠금·매핑이 남은 채 해제", src: ["kernel/using-mdls.md"] },
  };
  // functions research tools treat as dangerous when user input reaches them (RESEARCH.md 2.7)
  var SINKS = {
    MmMapIoSpace: "물리 메모리 매핑", ZwMapViewOfSection: "섹션(물리 메모리 등) 매핑", ZwOpenProcess: "프로세스 핸들 열기",
  };
  var CROSS = {
    B1: "syscall 진입 (사용자 → 커널)", B3: "I/O 관리자 → 드라이버 디스패치", B4: "드라이버 → 하위 드라이버",
    B5: "커널 → 사용자 복귀", B6: "임의 스레드 문맥으로 전환", B7: "장치 인터럽트", B8: "구성 저장소 → 커널", B10: "콜백 호출 (문맥은 호출하는 쪽이 정함)",
  };
  var SRC_RE = /^(https?:\/\/\S+|[a-z0-9-]+\/[\w.\-\/]+\.md)$/;

  function list(v) { return v == null ? [] : Array.isArray(v) ? v : [v]; }
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o || {}, k); }
  function inVariant(x, v) { return !x.only || list(x.only).indexOf(v) >= 0; }
  function variantsOf(def) { return list(def.variants).length ? list(def.variants) : [{ id: "default", label: "기본" }]; }
  function opTargets(op) {
    var t = list(op.what).slice();
    if (op.from) t.push(op.from);
    if (op.to && !OPS[op.op].toNode && !OPS[op.op].toAgent) t.push(op.to);
    if (op.into) t.push(op.into);
    return t;
  }

  // ── schema check: returns a list of human-readable errors (empty = valid) ──
  function validate(def, opts) {
    var errs = [], resolve = opts && opts.resolve, id = def && def.id || "?";
    function err(m) { errs.push(id + ": " + m); }
    function node(name, where) { if (resolve && name && !resolve(name)) err(where + " 노드 없음 " + name); }
    function source(s, where) { if (!SRC_RE.test(String(s))) err(where + " 출처 형식 " + s); }
    if (!def || !def.id) return ["trace: id 없음"];
    if (!def.title) err("title 없음");
    var vids = variantsOf(def).map(function (v) { return v.id; });
    if (new Set(vids).size !== vids.length) err("갈래 id 중복");
    function only(x, where) { list(x.only).forEach(function (v) { if (vids.indexOf(v) < 0) err(where + " 없는 갈래 " + v); }); }
    var agents = def.agents || {}, inst = def.instances || {};
    Object.keys(agents).forEach(function (k) {
      var a = agents[k];
      if (AGENT_KINDS.indexOf(a.kind) < 0) err("agent " + k + " kind " + a.kind);
      if (ZONES.indexOf(a.zone) < 0) err("agent " + k + " zone " + a.zone);
      node(a.node, "agent " + k);
      only(a, "agent " + k);
    });
    Object.keys(inst).forEach(function (k) {
      var x = inst[k];
      if (!has(ORIGINS, x.origin)) err("instance " + k + " origin " + x.origin);
      if (x.owner && !agents[x.owner]) err("instance " + k + " owner " + x.owner);
      if (x.describes && !inst[x.describes]) err("instance " + k + " describes " + x.describes);
      if (x.zone && ZONES.indexOf(x.zone) < 0) err("instance " + k + " zone " + x.zone);
      if (!x.node && !x.label) err("instance " + k + " node 또는 label 필요");
      node(x.node, "instance " + k);
      if (x.live === "inferred") list(x.because).length ? list(x.because).forEach(function (s) { source(s, "instance " + k); }) : err("instance " + k + " live: inferred에는 because 필요");
      if (x.origin === "U.via" && !list(x.because).length) err("instance " + k + " U.via에는 because 필요");
      list(x.because).forEach(function (s) { source(s, "instance " + k); });
      only(x, "instance " + k);
    });
    // an op active in a variant may only touch instances that exist in that variant
    function active(x, set) { return x.only ? set.filter(function (v) { return list(x.only).indexOf(v) >= 0; }) : set; }
    var steps = list(def.steps), seen = {};
    if (!steps.length) err("steps 없음");
    steps.forEach(function (st, i) {
      var w = "step " + (st.id || i);
      if (!st.id) err(w + " id 없음");
      else if (seen[st.id]) err(w + " id 중복"); else seen[st.id] = true;
      if (!agents[st.by]) err(w + " by " + st.by);
      node(st["do"], w);
      only(st, w);
      Object.keys(st.ctx || {}).forEach(function (k) {
        var v = st.ctx[k];
        if (k === "process") { if (!agents[v] && PROCESS_SPECIAL.indexOf(v) < 0) err(w + " ctx.process " + v); }
        else if (!CTX[k]) err(w + " ctx 키 " + k);
        else if (CTX[k].indexOf(v) < 0) err(w + " ctx." + k + " " + v);
      });
      if (st.ctl) {
        if (CTL.indexOf(st.ctl.kind) < 0) err(w + " ctl.kind " + st.ctl.kind);
        node(st.ctl.via, w + " ctl.via");
      }
      factBasis(st, w, true);
      list(st.ops).forEach(function (op, j) {
        var ow = w + " op " + j, spec = OPS[op.op];
        if (!spec) { err(ow + " 동작 없음 " + op.op); return; }
        only(op, ow);
        if (op.by && !agents[op.by]) err(ow + " by " + op.by);
        (spec.args || ["what"]).forEach(function (a) { if (op[a] == null) err(ow + " " + op.op + "에 " + a + " 필요"); });
        if (spec.toNode) node(String(op.to).split(".")[0], ow);
        if (spec.toAgent && !agents[op.to]) err(ow + " to " + op.to);
        opTargets(op).forEach(function (t) {
          if (!inst[t]) { err(ow + " 인스턴스 없음 " + t); return; }
          active(op, active(st, vids)).forEach(function (v) { if (!inVariant(inst[t], v)) err(ow + " 갈래 " + v + "에 없는 인스턴스 " + t); });
        });
        if (op.len && !inst[op.len]) err(ow + " len 인스턴스 없음 " + op.len);
        if (op.op === "check" && CHECK_KINDS.indexOf(op.kind) < 0) err(ow + " check.kind " + op.kind);
        if (op.op === "resolve" && ["UserMode", "KernelMode"].indexOf(op.mode) < 0) err(ow + " resolve.mode " + op.mode);
        if (op.op === "resolve" && op.type) node(op.type, ow + " type");
        factBasis(op, ow, false);
      });
    });
    Object.keys(def.expect || {}).forEach(function (v) {
      if (vids.indexOf(v) < 0) err("expect 없는 갈래 " + v);
      list(def.expect[v]).forEach(function (c) { if (!RULES[c]) err("expect 없는 규칙 " + c); });
    });
    function factBasis(x, w, required) {
      var b = x.basis || (x.src ? "doc" : null);
      if (!b) { if (required) err(w + " 출처(src) 또는 basis 필요"); return; }
      if (BASIS.indexOf(b) < 0) err(w + " basis " + b);
      list(x.src).forEach(function (s) { source(s, w); });
      if (b === "doc" && !list(x.src).length) err(w + " basis: doc에는 src 필요");
      if (b === "inferred") { if (!list(x.because).length) err(w + " basis: inferred에는 because 필요"); list(x.because).forEach(function (s) { source(s, w); }); }
      if ((b === "symbol" || b === "book") && !x.cite) err(w + " basis: " + b + "에는 cite 필요");
    }
    return errs;
  }

  // ── analysis of one variant ──
  function analyze(def, variant) {
    var vid = variant || variantsOf(def)[0].id;
    var agents = def.agents || {}, decl = def.instances || {};
    var I = {};
    Object.keys(decl).forEach(function (k) {
      if (!inVariant(decl[k], vid)) return;
      var o = ORIGINS[decl[k].origin] || {};
      I[k] = {
        id: k, decl: decl[k], origin: decl[k].origin,
        taint: { ctl: !!o.ctl, live: !!o.live, user: !!o.user, handle: !!o.handle, chosen: false, cfg: !!o.cfg, hw: !!o.hw, liveBasis: o.live ? "origin" : null },
        counters: {}, freed: null, timeline: [], derivedFrom: decl[k].describes ? [] : [], derivedTo: [],
      };
    });
    var steps = [], ctx = {}, flags = [], crossings = [], firstUse = {}, validations = {}, probed = {}, lenChecked = {}, liveReads = {}, driverWrote = {};
    function flag(code, st, opIdx, inst, msg) {
      flags.push({ code: code, title: RULES[code].t, step: st.id, op: opIdx, instance: inst || null, msg: msg, src: RULES[code].src });
    }
    function agentOf(op, st) { return agents[op.by || st.by] || {}; }
    var prev = null;
    list(def.steps).forEach(function (raw) {
      if (!inVariant(raw, vid)) return;
      ctx = Object.assign({}, ctx, raw.ctx || {});
      var st = { id: raw.id, "do": raw["do"], by: raw.by, text: raw.text || "", ctx: Object.assign({}, ctx), ctl: raw.ctl || null,
        src: list(raw.src), quote: raw.quote || "", basis: raw.basis || "doc", because: list(raw.because), cite: raw.cite || "",
        ops: list(raw.ops).filter(function (op) { return inVariant(op, vid); }), crossings: [], flags: [], index: steps.length };
      // control/context crossings
      if (prev) {
        if (prev.ctx.mode !== st.ctx.mode && st.ctx.mode) crossings.push(cross(st.ctx.mode === "kernel" ? "B1" : "B5", st));
        if (prev.ctx.thread !== st.ctx.thread && st.ctx.thread === "arbitrary") crossings.push(cross("B6", st));
      }
      if (st.ctl) {
        var a = agents[st.by] || {};
        var from = agents[st.ctl.from] || {};
        if (st.ctl.kind === "dispatch" && a.kind === "driver") crossings.push(cross(from.kind === "driver" && st.ctl.from !== st.by ? "B4" : "B3", st));
        if (st.ctl.kind === "callback") crossings.push(cross("B10", st));
        if (st.ctl.kind === "interrupt") crossings.push(cross("B7", st));
      }
      st.ops.forEach(function (op, j) { applyOp(st, op, j); });
      steps.push(st); prev = st;
    });
    function cross(code, st) { var c = { code: code, title: CROSS[code], step: st.id, kind: "control" }; st.crossings.push(c); return c; }

    function applyOp(st, op, j) {
      var spec = OPS[op.op], ag = agentOf(op, st), kernel = ag.zone === "kernel", driver = ag.kind === "driver";
      var targets = opTargets(op);
      // use after free
      targets.forEach(function (t) { if (I[t] && I[t].freed && op.op !== "free") flag("W9", st, j, t, I[t].freed + " 단계에서 해제된 " + t + "에 " + op.op); });
      // lifecycle counters
      if (spec.life) {
        var on = spec.on === "to" ? [op.to] : list(op.what);
        on.forEach(function (t) {
          var x = I[t]; if (!x) return;
          x.counters[spec.life] = (x.counters[spec.life] || 0) + spec.d;
          if (op.op === "free") {
            ["pin", "map", "lock", "queue"].forEach(function (k) { if (x.counters[k] > 0) flag("W11", st, j, t, t + "의 " + k + "이(가) 남은 채 해제"); });
            Object.keys(I).forEach(function (k) {
              if (I[k].derivedFrom.indexOf(t) >= 0 && I[k].counters.map > 0) { flag("W11", st, j, k, t + "을(를) 해제했지만 " + k + " 매핑이 남음"); I[k].orphaned = st.id; }
            });
            x.freed = st.id;
          }
        });
      }
      if (op.op === "resolve" && op.ref && I[op.to]) I[op.to].counters.ref = (I[op.to].counters.ref || 0) + 1;
      // provenance
      if (op.op === "capture" && I[op.to] && I[op.from]) {
        derive(op.from, op.to); I[op.to].taint.ctl = I[op.from].taint.ctl; I[op.to].taint.live = false;
      }
      if (op.op === "map" && I[op.to] && I[op.from]) {
        derive(op.from, op.to);
        var src = I[op.from].decl.describes && I[I[op.from].decl.describes] || I[op.from];
        if (src !== I[op.from]) derive(src.id, op.to);
        I[op.to].taint.ctl = src.taint.ctl;
        I[op.to].taint.live = src.taint.live || I[op.to].decl.live === "inferred";
        if (I[op.to].decl.live === "inferred") I[op.to].taint.liveBasis = "inferred";
      }
      if (op.op === "resolve" && I[op.to] && I[op.from]) { derive(op.from, op.to); I[op.to].taint.chosen = I[op.from].taint.ctl; }
      if (op.op === "copyout" && I[op.to] && I[op.from]) derive(op.from, op.to);
      // timeline
      targets.forEach(function (t) {
        if (!I[t]) return;
        I[t].timeline.push({ step: st.id, index: st.index, op: op.op, by: op.by || st.by, role: roleIn(op, t), state: STATE[op.op] || null,
          counters: Object.assign({}, I[t].counters), field: op.field || null, kind: op.kind || null, mode: op.mode || null });
      });
      // data entering a kernel agent: first use, and the checks made before it
      if (kernel) targets.forEach(function (t) {
        var x = I[t]; if (!x || !(x.taint.ctl || x.taint.cfg || x.taint.hw || x.taint.chosen)) return;
        if (spec.check || op.op === "resolve" && op.from === t || op.op === "capture" && op.from === t) {
          (validations[t] = validations[t] || []).push({ step: st.id, index: st.index, op: op.op, kind: op.kind || null, by: op.by || st.by, mode: op.mode || null });
        }
        // a destination (copyout/put target) is not a use of the value that is already there
        var use = spec.access || spec.reads && op.from === t || (op.op === "copyout" || op.op === "resolve") && op.from === t ||
          (op.op === "put" || op.op === "pass") && list(op.what).indexOf(t) >= 0;
        var key = t + "@" + (op.by || st.by);
        if (use && !firstUse[key]) {
          firstUse[key] = true;
          var what = x.taint.cfg ? "구성 값" : x.taint.hw ? "장치 값" : x.origin === "K.copy" ? "캡처한 사용자 값" : x.taint.chosen ? "사용자가 고른 객체" : "사용자 통제 값";
          var entry = { code: x.taint.cfg ? "B8" : x.taint.hw ? "B7" : "DATA", title: (agents[op.by || st.by] || {}).label + "이(가) " + what + "을 사용",
            step: st.id, index: st.index, kind: "data", instance: t, origin: x.origin, by: op.by || st.by, op: op.op, checks: [] };
          crossings.push(entry); st.crossings.push(entry);
        }
      });
      if ((op.op === "copyout" || op.op === "return") && (op.op === "return" ? agents[op.to] && agents[op.to].zone === "user" : I[op.to] && I[op.to].taint.user)) {
        var e = { code: "B5", title: "커널 데이터가 사용자에게 전달", step: st.id, index: st.index, kind: "data", instance: list(op.what)[0] || op.from, by: op.by || st.by, op: op.op, checks: [] };
        crossings.push(e); st.crossings.push(e);
      }
      // flags
      if (spec.check) {
        list(op.what).forEach(function (t) { if (op.op === "probe") probed[t] = true; if (op.kind === "len") lenChecked[t] = true; });
      }
      if (kernel && (spec.access || spec.reads)) {
        var reads = op.op === "capture" ? [op.from] : spec.writes ? [] : list(op.what);
        var touched = op.op === "capture" ? [op.from] : list(op.what);
        touched.forEach(function (t) {
          var x = I[t]; if (!x) return;
          if (x.taint.user && !probed[t]) flag("W1", st, j, t, t + "을(를) probe 없이 " + op.op);
          if (x.taint.user) {
            var bad = [];
            if (st.ctx.process && x.decl.owner && st.ctx.process !== x.decl.owner) bad.push("프로세스 문맥 " + st.ctx.process);
            if (st.ctx.irql === "DISPATCH" || st.ctx.irql === "DIRQL") bad.push("IRQL " + st.ctx.irql);
            if (bad.length) flag("W3", st, j, t, t + " 접근: " + bad.join(", "));
          }
        });
        reads.forEach(function (t) {
          var x = I[t]; if (!x || !x.taint.live) return;
          liveReads[t] = (liveReads[t] || 0) + 1;
          if (liveReads[t] === 2) flag("W2", st, j, t, t + "을(를) 캡처 없이 다시 읽음" + (x.taint.liveBasis === "inferred" ? " (변경 가능성은 추론)" : ""));
        });
        if (op.len && driver && !lenChecked[op.len]) flag("W6", st, j, list(op.what)[0] || op.from, op.len + " 검사 전에 " + op.op);
        if (spec.writes && driver) list(op.what).forEach(function (t) { driverWrote[t] = true; });
      }
      if (op.op === "resolve") {
        var f = I[op.from];
        if (f && f.taint.handle && op.mode === "KernelMode") flag("W4", st, j, op.from, "사용자 핸들을 KernelMode로 해석");
        if (!op.type) flag("W10", st, j, op.from, "ObjectType 없이 해석");
      }
      if (op.op === "pass") {
        var fn = String(op.to).split(".")[0], ctlVal = list(op.what).some(function (t) { return I[t] && (I[t].taint.ctl || I[t].taint.chosen); });
        if (SINKS[fn] && ctlVal) flag("W7", st, j, list(op.what)[0], fn + " (" + SINKS[fn] + ")");
        if (/^Zw/.test(fn) && list(op.what).some(function (t) { return I[t] && I[t].taint.ctl; })) flag("W4", st, j, list(op.what)[0], "사용자 값을 " + fn + "에 전달 (PreviousMode = KernelMode)");
      }
      if (op.op === "copyout" && I[op.from] && I[op.from].timeline.some(function (e) { return e.op === "create"; }) && !driverWrote[op.from]) {
        flag("W8", st, j, op.from, op.from + "을(를) 드라이버가 채우지 않음");
      }
    }
    function derive(a, b) {
      if (I[b].derivedFrom.indexOf(a) < 0) I[b].derivedFrom.push(a);
      if (I[a].derivedTo.indexOf(b) < 0) I[a].derivedTo.push(b);
    }
    function roleIn(op, t) {
      if (op.from === t) return "from"; if (op.to === t) return "to"; if (op.into === t) return "into"; return "what";
    }
    // every check made on a used value or on what it came from, and whether it came before the use (Q4)
    function ancestry(t, seen) {
      seen = seen || {}; if (seen[t] || !I[t]) return []; seen[t] = true;
      return [t].concat.apply([t], I[t].derivedFrom.map(function (a) { return ancestry(a, seen); }));
    }
    crossings.forEach(function (c) {
      if (c.kind !== "data" || !c.instance) return;
      ancestry(c.instance).forEach(function (t, i, arr) {
        if (arr.indexOf(t) !== i) return;
        (validations[t] || []).forEach(function (v) {
          c.checks.push({ instance: t, step: v.step, op: v.op, kind: v.kind, by: v.by, mode: v.mode, before: v.index <= c.index });
        });
      });
    });
    // end of trace: unbalanced lifecycles
    var last = steps[steps.length - 1];
    Object.keys(I).forEach(function (k) {
      var x = I[k]; if (x.decl.escapes || x.decl.scope === "local" || x.orphaned) return;
      Object.keys(x.counters).forEach(function (c) {
        if (x.freed) return; // anything still held at free was already reported as W11
        if (x.counters[c] !== 0 && last) flag("W5", last, -1, k, k + " " + c + " " + (x.counters[c] > 0 ? "+" : "") + x.counters[c]);
      });
    });
    flags.forEach(function (f) { var s = steps.filter(function (x) { return x.id === f.step; })[0]; if (s) s.flags.push(f); });
    return { trace: def, variant: vid, steps: steps, instances: I, crossings: crossings, flags: flags };
  }

  // ── projections (RESEARCH.md 8): what a view asks the model for ──
  function spine(A) {
    return A.steps.map(function (s) {
      return { id: s.id, index: s.index, "do": s["do"], by: s.by, text: s.text, ctx: s.ctx, ctl: s.ctl, ops: s.ops, src: s.src, quote: s.quote,
        basis: s.basis, because: s.because, cite: s.cite, crossings: s.crossings, flags: s.flags };
    });
  }
  function lens(A, id) {
    var x = A.instances[id]; if (!x) return null;
    function chain(ids, key, seen) {
      return ids.reduce(function (a, k) { if (seen[k]) return a; seen[k] = true; return a.concat([k], chain(A.instances[k][key], key, seen)); }, []);
    }
    return { id: id, decl: x.decl, origin: x.origin, taint: x.taint, timeline: x.timeline, counters: x.counters, freed: x.freed,
      ancestors: chain(x.derivedFrom, "derivedFrom", {}), descendants: chain(x.derivedTo, "derivedTo", {}),
      flags: A.flags.filter(function (f) { return f.instance === id; }) };
  }
  function ledger(A) { return A.crossings.slice(); }
  function inputs(A) {
    return Object.keys(A.instances).filter(function (k) { var t = A.instances[k].taint; return t.ctl || t.cfg || t.hw; }).map(function (k) {
      var L = lens(A, k), reach = [k].concat(L.descendants);
      var uses = [], sinks = [];
      A.steps.forEach(function (s) {
        s.ops.forEach(function (op, j) {
          var hit = opTargets(op).filter(function (t) { return reach.indexOf(t) >= 0; });
          if (!hit.length) return;
          uses.push({ step: s.id, op: op.op, instances: hit, by: op.by || s.by });
          if (op.op === "pass") sinks.push({ step: s.id, to: op.to, sink: SINKS[String(op.to).split(".")[0]] || null });
        });
      });
      return { id: k, origin: A.instances[k].origin, reach: L.descendants, uses: uses, sinks: sinks,
        flags: A.flags.filter(function (f) { return reach.indexOf(f.instance) >= 0; }) };
    });
  }
  function flagsOf(A) { return A.flags.slice(); }
  function compare(def, va, vb) {
    var A = analyze(def, va), B = analyze(def, vb);
    var key = function (op) { return JSON.stringify(op); };
    var ids = list(def.steps).map(function (s) { return s.id; });
    var rows = ids.map(function (id) {
      var a = A.steps.filter(function (s) { return s.id === id; })[0], b = B.steps.filter(function (s) { return s.id === id; })[0];
      var ka = a ? a.ops.map(key) : [], kb = b ? b.ops.map(key) : [];
      return { id: id, inA: !!a, inB: !!b,
        onlyA: a ? a.ops.filter(function (o) { return kb.indexOf(key(o)) < 0; }) : [],
        onlyB: b ? b.ops.filter(function (o) { return ka.indexOf(key(o)) < 0; }) : [] };
    }).filter(function (r) { return r.inA !== r.inB || r.onlyA.length || r.onlyB.length; });
    return { a: va, b: vb, steps: rows, flagsA: A.flags, flagsB: B.flags };
  }
  // type → where instances of it appear (P6: entry from the existing map)
  function typeIndex(defs, resolve) {
    var out = {};
    list(defs).forEach(function (def) {
      Object.keys(def.instances || {}).forEach(function (k) {
        var n = def.instances[k].node, id = n && (resolve ? resolve(n) : n);
        if (id) (out[id] = out[id] || []).push({ trace: def.id, instance: k });
      });
      list(def.steps).forEach(function (s) {
        var id = s["do"] && (resolve ? resolve(s["do"]) : s["do"]);
        if (id) (out[id] = out[id] || []).push({ trace: def.id, step: s.id });
      });
    });
    return out;
  }
  function flagCodes(A) { return Array.from(new Set(A.flags.map(function (f) { return f.code; }))).sort(); }

  return {
    ORIGINS: ORIGINS, OPS: OPS, RULES: RULES, SINKS: SINKS, CROSS: CROSS,
    validate: validate, analyze: analyze, variants: variantsOf,
    spine: spine, lens: lens, ledger: ledger, inputs: inputs, flags: flagsOf, compare: compare, typeIndex: typeIndex, flagCodes: flagCodes,
  };
});
