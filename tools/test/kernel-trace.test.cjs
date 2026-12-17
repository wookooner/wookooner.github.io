// Run from the repo root: node --test tools/test/kernel-trace.test.cjs
// Each teaching flag (W rule) has at least one trace that must raise it and one that must not.
const test = require("node:test");
const assert = require("node:assert/strict");
const T = require("../../assets/kernel-map/trace.js");

const SRC = ["kernel/using-mdls.md"];
const AGENTS = {
  app: { kind: "process", zone: "user" },
  io: { kind: "component", zone: "kernel", label: "I/O 관리자" },
  drv: { kind: "driver", zone: "kernel", label: "드라이버" },
  low: { kind: "driver", zone: "kernel", label: "하위 드라이버" },
};
const KCTX = { mode: "kernel", prev: "user", thread: "requester", process: "app", irql: "PASSIVE" };

// one-step-per-entry trace; steps: [by, ops, extra]
function trace(instances, steps, extra) {
  return Object.assign({
    id: "t", title: "t", agents: AGENTS, instances,
    steps: steps.map(([by, ops, more], i) => Object.assign({ id: "s" + i, by, src: SRC, ops }, i === 0 ? { ctx: KCTX } : {}, more || {})),
  }, extra || {});
}
const codes = (def, v) => T.flagCodes(T.analyze(def, v));
const UMEM = { origin: "U.mem", owner: "app", label: "사용자 버퍼" };

test("W1: user memory touched without probe", () => {
  assert.deepEqual(codes(trace({ u: UMEM }, [["drv", [{ op: "read", what: "u" }]]])), ["W1"]);
  assert.deepEqual(codes(trace({ u: UMEM }, [["drv", [{ op: "probe", what: "u" }, { op: "read", what: "u" }]]])), []);
  assert.deepEqual(codes(trace({ u: UMEM }, [["app", [{ op: "read", what: "u" }]]], {
    steps: [{ id: "s0", by: "app", src: SRC, ctx: { mode: "user" }, ops: [{ op: "read", what: "u" }] }] })), [], "user mode reading its own memory");
});

test("W2: same user memory read twice; capture breaks it", () => {
  const twice = trace({ u: UMEM }, [["drv", [{ op: "probe", what: "u" }, { op: "read", what: "u" }, { op: "read", what: "u" }]]]);
  assert.deepEqual(codes(twice), ["W2"]);
  const captured = trace({ u: UMEM, k: { origin: "K.copy", label: "사본", scope: "local" } },
    [["drv", [{ op: "probe", what: "u" }, { op: "capture", from: "u", to: "k" }, { op: "read", what: "k" }, { op: "read", what: "k" }]]]);
  assert.deepEqual(codes(captured), []);
  const A = T.analyze(captured);
  assert.equal(A.instances.k.taint.ctl, true, "a capture still carries user control");
  assert.equal(A.instances.k.taint.live, false, "but no longer changes underneath");
});

test("W2 through an MDL alias is marked as inferred", () => {
  const def = trace({ u: UMEM, mdl: { origin: "K.own", node: "MDL", describes: "u", escapes: true },
    va: { origin: "K.alias", label: "va", escapes: true, live: "inferred", because: SRC } },
    [["drv", [{ op: "map", from: "mdl", to: "va" }, { op: "read", what: "va" }, { op: "read", what: "va" }]]]);
  const A = T.analyze(def);
  assert.deepEqual(T.flagCodes(A), ["W2"]);
  assert.equal(A.instances.va.taint.liveBasis, "inferred");
  assert.match(A.flags[0].msg, /추론/);
  assert.deepEqual(T.lens(A, "va").ancestors.sort(), ["mdl", "u"]);
});

test("W3: user memory outside the requester's process or above APC level", () => {
  const at = ctx => trace({ u: UMEM }, [["drv", [{ op: "probe", what: "u" }]], ["drv", [{ op: "write", what: "u" }], { ctx }]]);
  assert.deepEqual(codes(at({ irql: "DISPATCH" })), ["W3"]);
  assert.deepEqual(codes(at({ process: "arbitrary" })), ["W3"]);
  assert.deepEqual(codes(at({})), []);
});

test("W4: user handle resolved as KernelMode, or user value passed to Zw", () => {
  const H = { h: { origin: "U.handle", owner: "app", label: "h" }, o: { origin: "K.obj", label: "o", escapes: true } };
  const res = mode => trace(H, [["drv", [{ op: "resolve", from: "h", to: "o", mode, type: "FILE_OBJECT", ref: true }]]]);
  assert.deepEqual(codes(res("KernelMode")), ["W4"]);
  assert.deepEqual(codes(res("UserMode")), []);
  const pass = fn => trace({ n: { origin: "U.name", label: "n" } }, [["drv", [{ op: "pass", what: "n", to: fn }]]]);
  assert.deepEqual(codes(pass("ZwOpenKey")), ["W4"]);
  assert.deepEqual(codes(pass("NtOpenKey")), []);
});

test("W5: lifecycle left open at the end unless it escapes", () => {
  const obj = extra => ({ o: Object.assign({ origin: "K.own", label: "o" }, extra) });
  assert.deepEqual(codes(trace(obj(), [["drv", [{ op: "create", what: "o" }]]])), ["W5"]);
  assert.deepEqual(codes(trace(obj({ escapes: true }), [["drv", [{ op: "create", what: "o" }]]])), []);
  assert.deepEqual(codes(trace(obj(), [["drv", [{ op: "create", what: "o" }, { op: "free", what: "o" }]]])), []);
  assert.deepEqual(codes(trace(obj(), [["drv", [{ op: "register", what: "o" }]]])), ["W5"]);
  assert.deepEqual(codes(trace(obj(), [["drv", [{ op: "register", what: "o" }, { op: "unregister", what: "o" }]]])), []);
});

test("W6: driver uses a buffer before checking the user length; the I/O manager is not judged", () => {
  const I = { b: { origin: "K.own", label: "b", escapes: true }, n: { origin: "U.len", label: "n" } };
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "read", what: "b", len: "n" }]]])), ["W6"]);
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "check", kind: "len", what: "n" }, { op: "read", what: "b", len: "n" }]]])), []);
  assert.deepEqual(codes(trace(I, [["io", [{ op: "read", what: "b", len: "n" }]]])), []);
});

test("W7: user-controlled value reaches a sink named by POPKORN", () => {
  const I = { a: { origin: "U.val", label: "a" }, k: { origin: "K.own", label: "k" } };
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "pass", what: "a", to: "MmMapIoSpace" }]]])), ["W7"]);
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "pass", what: "k", to: "MmMapIoSpace" }]]])), []);
  const viaCopy = trace({ u: UMEM, c: { origin: "K.copy", label: "c", scope: "local" } },
    [["drv", [{ op: "probe", what: "u" }, { op: "capture", from: "u", to: "c" }, { op: "pass", what: "c", to: "MmMapIoSpace.PhysicalAddress" }]]]);
  assert.deepEqual(codes(viaCopy), ["W7"], "capturing does not make the value trusted");
  const inp = T.inputs(T.analyze(viaCopy)).find(x => x.id === "u");
  assert.deepEqual(inp.reach, ["c"]);
  assert.equal(inp.sinks[0].sink, T.SINKS.MmMapIoSpace);
});

test("W8: kernel buffer copied to the user without the driver filling it", () => {
  const I = { b: { origin: "K.own", label: "b" }, u: UMEM };
  const run = writes => trace(I, [["io", [{ op: "create", what: "b" }]],
    ["drv", writes ? [{ op: "write", what: "b" }] : [{ op: "read", what: "b" }]],
    ["io", [{ op: "copyout", from: "b", to: "u" }, { op: "free", what: "b" }]]]);
  assert.deepEqual(codes(run(false)), ["W8"]);
  assert.deepEqual(codes(run(true)), []);
});

test("W9/W11: use after free, and free while locked or mapped", () => {
  const I = { m: { origin: "K.own", label: "m" } };
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "create", what: "m" }, { op: "free", what: "m" }, { op: "read", what: "m" }]]])), ["W9"]);
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "create", what: "m" }, { op: "lock", what: "m" }, { op: "free", what: "m" }]]])), ["W11"]);
  assert.deepEqual(codes(trace(I, [["drv", [{ op: "create", what: "m" }, { op: "lock", what: "m" }, { op: "unlock", what: "m" }, { op: "free", what: "m" }]]])), []);
});

test("W10: handle resolved without an object type", () => {
  const H = { h: { origin: "U.handle", label: "h" }, o: { origin: "K.obj", label: "o", escapes: true } };
  assert.deepEqual(codes(trace(H, [["drv", [{ op: "resolve", from: "h", to: "o", mode: "UserMode" }]]])), ["W10"]);
  const A = T.analyze(trace(H, [["drv", [{ op: "resolve", from: "h", to: "o", mode: "UserMode", type: "FILE_OBJECT", ref: true }]]]));
  assert.equal(A.instances.o.taint.chosen, true, "the user chose which object");
  assert.equal(A.instances.o.counters.ref, 1);
});

test("crossings are computed from context and control, not written", () => {
  const def = {
    id: "x", title: "x", agents: AGENTS,
    instances: { h: { origin: "U.handle", label: "h" }, o: { origin: "K.obj", label: "o", escapes: true }, cfg: { origin: "CFG", label: "c" }, b: { origin: "K.own", label: "b", escapes: true }, u: UMEM },
    steps: [
      { id: "a", by: "app", src: SRC, ctx: { mode: "user" } },
      { id: "b", by: "io", src: SRC, ctx: { mode: "kernel", prev: "user" }, ctl: { kind: "syscall" }, ops: [{ op: "resolve", from: "h", to: "o", mode: "UserMode", type: "FILE_OBJECT" }] },
      { id: "c", by: "drv", src: SRC, ctl: { kind: "dispatch" }, ops: [{ op: "read", what: "cfg" }] },
      { id: "d", by: "low", src: SRC, ctl: { kind: "dispatch", from: "drv" } },
      { id: "e", by: "drv", src: SRC, ctx: { thread: "arbitrary" }, ctl: { kind: "callback" } },
      { id: "f", by: "io", src: SRC, ops: [{ op: "copyout", from: "b", to: "u" }] },
    ],
  };
  const L = T.ledger(T.analyze(def)).map(c => c.code + "@" + c.step);
  assert.deepEqual(L, ["B1@b", "DATA@b", "B3@c", "B8@c", "B4@d", "B6@e", "B10@e", "B5@f"]);
  const handle = T.ledger(T.analyze(def)).find(c => c.code === "DATA");
  assert.deepEqual(handle.checks.map(k => k.op + ":" + k.before), ["resolve:true"]);
});

test("variants filter instances, steps and ops; compare shows the difference", () => {
  const def = trace({ u: UMEM, k: { origin: "K.copy", label: "k", scope: "local", only: ["safe"] } },
    [["drv", [{ op: "probe", what: "u" }, { op: "capture", from: "u", to: "k", only: ["safe"] },
      { op: "read", what: "u", only: ["bad"] }, { op: "read", what: "u", only: ["bad"] }]]],
    { variants: [{ id: "safe", label: "s" }, { id: "bad", label: "b", mistake: true }], expect: { bad: ["W2"] } });
  assert.deepEqual(T.validate(def), []);
  assert.deepEqual(codes(def, "safe"), []);
  assert.deepEqual(codes(def, "bad"), ["W2"]);
  assert.equal(T.analyze(def, "bad").instances.k, undefined);
  const d = T.compare(def, "safe", "bad");
  assert.equal(d.steps.length, 1);
  assert.deepEqual(d.steps[0].onlyA.map(o => o.op), ["capture"]);
  assert.deepEqual(d.steps[0].onlyB.map(o => o.op), ["read", "read"]);
});

test("validate rejects what the analysis cannot trust", () => {
  const ok = trace({ u: UMEM }, [["drv", [{ op: "probe", what: "u" }]]]);
  assert.deepEqual(T.validate(ok), []);
  const bad = trace({ u: UMEM, x: { origin: "U.nope", label: "x" }, v: { origin: "U.via", label: "v" } }, [
    ["drv", [{ op: "frob", what: "u" }, { op: "read", what: "missing" }, { op: "check", kind: "vibes", what: "u" }, { op: "resolve", from: "u", to: "u" }]],
    ["ghost", []],
  ], { expect: { default: ["W99"] } });
  bad.steps[1].src = undefined;
  bad.steps.push({ id: "s0", by: "drv", basis: "inferred" });
  const e = T.validate(bad).join("\n");
  for (const m of ["origin U.nope", "U.via에는 because", "동작 없음 frob", "인스턴스 없음 missing", "check.kind vibes",
    "resolve.mode", "by ghost", "출처(src) 또는 basis", "id 중복", "inferred에는 because", "없는 규칙 W99"]) assert.match(e, new RegExp(m.replace(/[.()]/g, "\\$&")), m);
  const names = T.validate(trace({ u: Object.assign({ node: "NoSuchNode" }, UMEM) }, [["drv", [], { do: "AlsoMissing" }]]), { resolve: n => n === "Real" ? "real" : null }).join("\n");
  assert.match(names, /노드 없음 NoSuchNode/);
  assert.match(names, /노드 없음 AlsoMissing/);
  const wrongVariant = trace({ u: Object.assign({ only: ["a"] }, UMEM) }, [["drv", [{ op: "read", what: "u" }]]], { variants: [{ id: "a", label: "a" }, { id: "b", label: "b" }] });
  assert.match(T.validate(wrongVariant).join("\n"), /갈래 b에 없는 인스턴스 u/);
});

test("context is inherited step to step until changed", () => {
  const A = T.analyze(trace({}, [["drv", []], ["drv", [], { ctx: { irql: "DISPATCH" } }], ["drv", []]]));
  assert.deepEqual(A.steps.map(s => s.ctx.irql), ["PASSIVE", "DISPATCH", "DISPATCH"]);
  assert.deepEqual(A.steps.map(s => s.ctx.process), ["app", "app", "app"]);
});

test("type index maps nodes to the traces and steps that use them", () => {
  const def = trace({ m: { origin: "K.own", node: "MDL", label: "m", escapes: true } }, [["drv", [{ op: "create", what: "m" }], { do: "IoAllocateMdl" }]]);
  const idx = T.typeIndex([def], n => n.toLowerCase());
  assert.deepEqual(idx.mdl, [{ trace: "t", instance: "m" }]);
  assert.deepEqual(idx.ioallocatemdl, [{ trace: "t", step: "s0" }]);
});
