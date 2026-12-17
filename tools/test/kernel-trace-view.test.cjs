// Run from the repo root: node --test tools/test/kernel-trace-view.test.cjs
// View helpers for /kernel-map/trace/: grid rows/columns, hash state, links. No DOM.
const test = require("node:test");
const assert = require("node:assert/strict");
const T = require("../../assets/kernel-map/trace.js");
const V = require("../../assets/kernel-map/trace-view.js");

// a small IOCTL trace in the shape of _data/kernel_trace.yml (buffered / neither / neither-twice)
const SRC = ["kernel/buffer-descriptions-for-i-o-control-codes.md"];
const IOCTL = {
  id: "ioctl", title: "ioctl",
  variants: [{ id: "buffered", label: "B" }, { id: "neither", label: "N" }, { id: "neither-twice", label: "N2", mistake: true }],
  agents: {
    app: { kind: "process", zone: "user", label: "앱" },
    io: { kind: "component", zone: "kernel", label: "I/O 관리자" },
    drv: { kind: "driver", zone: "kernel", label: "드라이버" },
  },
  instances: {
    inbuf: { origin: "U.mem", owner: "app", label: "입력 버퍼" },
    inlen: { origin: "U.len", owner: "app", node: "InputBufferLength" },
    irp: { origin: "K.own", node: "IRP", escapes: true },
    sysbuf: { origin: "K.own", node: "SystemBuffer", only: ["buffered"] },
  },
  steps: [
    { id: "call", do: "DeviceIoControl", by: "app", src: SRC, ctx: { mode: "user", prev: "user", thread: "requester", process: "app", irql: "PASSIVE" },
      ops: [{ op: "pass", what: ["inlen"], to: "NtDeviceIoControlFile" }] },
    { id: "syscall", do: "NtDeviceIoControlFile", by: "io", src: SRC, ctx: { mode: "kernel" }, ctl: { kind: "syscall" },
      ops: [{ op: "create", what: "irp" }] },
    { id: "buffers", do: "SystemBuffer", by: "io", src: SRC, ops: [
      { op: "create", what: "sysbuf", only: ["buffered"] },
      { op: "probe", what: "inbuf", only: ["buffered"] },
      { op: "capture", from: "inbuf", to: "sysbuf", len: "inlen", only: ["buffered"] },
      { op: "put", what: "inbuf", into: "irp", only: ["neither", "neither-twice"] },
    ] },
    { id: "handle", do: "IRP", by: "drv", src: SRC, ctl: { kind: "dispatch", from: "io" }, ops: [
      { op: "check", kind: "len", what: "inlen" },
      { op: "read", what: "sysbuf", len: "inlen", only: ["buffered"] },
      { op: "free", what: "sysbuf", only: ["buffered"] },
      { op: "probe", what: "inbuf", only: ["neither", "neither-twice"] },
      { op: "read", what: "inbuf", only: ["neither", "neither-twice"] },
      { op: "read", what: "inbuf", only: ["neither-twice"] },
    ] },
  ],
};
const DEFS = [IOCTL, { id: "other", title: "o", agents: { a: { kind: "process", zone: "user" } }, instances: {}, steps: [] }];
const col = (G, id) => G.columns.find(c => c.id === id);
const row = (G, id) => G.rows.find(r => r.id === id);

test("family groups origins by who controls them", () => {
  assert.equal(V.family("U.mem"), "user");
  assert.equal(V.family("U.handle"), "user");
  assert.equal(V.family("K.copy"), "kernel");
  assert.equal(V.family("CFG"), "config");
  assert.equal(V.family("HW"), "device");
});

test("opText names the other end of two-sided ops", () => {
  const cap = { op: "capture", from: "inbuf", to: "sysbuf" };
  assert.equal(V.opText(cap, "inbuf"), "capture →sysbuf");
  assert.equal(V.opText(cap, "sysbuf"), "capture ←inbuf");
  assert.equal(V.opText({ op: "check", kind: "len", what: "inlen" }, "inlen"), "check.len");
  assert.equal(V.opText({ op: "resolve", from: "h", to: "fo", mode: "UserMode" }, "h"), "resolve →fo (UserMode)");
  assert.equal(V.opText({ op: "put", what: "inbuf", into: "irp" }, "irp"), "put ←inbuf");
  assert.equal(V.opText({ op: "read", what: "x" }, "x"), "read");
});

test("grid: columns follow first use and drop instances not in the variant", () => {
  const B = V.grid(T.analyze(IOCTL, "buffered"));
  assert.deepEqual(B.columns.map(c => c.id), ["inlen", "irp", "inbuf", "sysbuf"]);
  assert.equal(col(B, "sysbuf").first, 2);
  assert.equal(col(B, "sysbuf").freed, 3);
  assert.equal(col(B, "inbuf").family, "user");
  const N = V.grid(T.analyze(IOCTL, "neither"));
  assert.equal(col(N, "sysbuf"), undefined);
});

test("grid: double fetch shows as two reads in one column, one flagged W2", () => {
  const G = V.grid(T.analyze(IOCTL, "neither-twice"));
  const cells = row(G, "handle").cells.inbuf.filter(c => c.op.op === "read");
  assert.equal(cells.length, 2);
  assert.deepEqual(cells.map(c => c.flags.includes("W2")), [false, true]);
});

test("grid: control crossings and changed context per row", () => {
  const G = V.grid(T.analyze(IOCTL, "buffered"));
  assert.deepEqual(row(G, "syscall").control.map(c => c.code), ["B1"]);
  assert.deepEqual(row(G, "handle").control.map(c => c.code), ["B3"]);
  assert.ok(row(G, "call").changed.includes("mode"));
  assert.deepEqual(row(G, "syscall").changed, ["mode"]);
  assert.deepEqual(row(G, "buffers").changed, []);
  assert.ok(row(G, "handle").data.some(c => c.code === "DATA" && c.instance === "sysbuf"));
});

test("grid: a two-sided op lands once in each column it touches", () => {
  const G = V.grid(T.analyze(IOCTL, "buffered"));
  const r = row(G, "buffers");
  assert.equal(r.cells.inbuf.filter(c => c.op.op === "capture").length, 1);
  assert.equal(r.cells.sysbuf.filter(c => c.op.op === "capture").length, 1);
  assert.equal(r.cells.sysbuf.find(c => c.op.op === "capture").role, "to");
});

test("grid with compare marks ops only in A and lists ops only in B", () => {
  const A = T.analyze(IOCTL, "buffered");
  const G = V.grid(A, T.compare(IOCTL, "buffered", "neither"));
  const r = row(G, "buffers");
  assert.equal(r.cells.inbuf.find(c => c.op.op === "capture").diff, "A");
  assert.deepEqual(r.onlyB.map(o => o.op), ["put"]);
  assert.equal(row(G, "call").cells.inlen[0].diff, null);
});

test("hash state round-trips and is normalized against the data", () => {
  const s = { trace: "ioctl", variant: "neither-twice", step: "handle", instance: "inbuf", cmp: "buffered" };
  assert.deepEqual(V.parseHash(V.formatHash(s)), s);
  assert.deepEqual(V.parseHash(""), { trace: null, variant: null, step: null, instance: null, cmp: null });
  assert.deepEqual(V.normalize({ trace: "nope" }, DEFS), { trace: "ioctl", variant: "buffered", step: null, instance: null, cmp: null });
  assert.deepEqual(V.normalize({ trace: "ioctl", variant: "neither", step: "zz", instance: "sysbuf", cmp: "neither" }, DEFS),
    { trace: "ioctl", variant: "neither", step: null, instance: null, cmp: null });
  assert.deepEqual(V.normalize({ trace: "other" }, DEFS), { trace: "other", variant: "default", step: null, instance: null, cmp: null });
});

test("opGroup sorts every verb into one colour group (RESEARCH 2.4)", () => {
  const g = op => V.opGroup({ op });
  assert.deepEqual(["create", "open", "ref", "register", "acquire", "lock", "queue"].map(g), Array(7).fill("up"));
  assert.deepEqual(["free", "close", "deref", "unregister", "release", "unlock", "unmap", "dequeue", "run"].map(g), Array(9).fill("down"));
  assert.deepEqual(["probe", "check"].map(g), ["check", "check"]);
  assert.deepEqual(["capture", "map", "resolve", "copyout", "zero", "restrict"].map(g), Array(6).fill("xform"));
  assert.deepEqual(["read", "write"].map(g), ["read", "write"]);
  assert.deepEqual(["put", "pass", "return"].map(g), ["flow", "flow", "flow"]);
  assert.deepEqual(["wait", "signal"].map(g), ["sync", "sync"]);
  for (const k of Object.keys(T.OPS)) assert.notEqual(g(k), "other", k);
});

test("crossGroup and ctxTone mark what matters for user memory", () => {
  assert.equal(V.crossGroup("B1"), "mode");
  assert.equal(V.crossGroup("B5"), "mode");
  assert.equal(V.crossGroup("B3"), "dispatch");
  assert.equal(V.crossGroup("B4"), "dispatch");
  assert.equal(V.crossGroup("B6"), "context");
  assert.equal(V.crossGroup("B7"), "device");
  assert.equal(V.crossGroup("B8"), "config");
  assert.equal(V.crossGroup("B10"), "callback");
  assert.equal(V.crossGroup("DATA"), "data");
  assert.equal(V.ctxTone("mode", "user"), "user");
  assert.equal(V.ctxTone("prev", "user"), "user");
  assert.equal(V.ctxTone("mode", "kernel"), "kernel");
  assert.equal(V.ctxTone("thread", "arbitrary"), "risk");
  assert.equal(V.ctxTone("process", "arbitrary"), "risk");
  assert.equal(V.ctxTone("irql", "DISPATCH"), "risk");
  assert.equal(V.ctxTone("irql", "DIRQL"), "high");
  assert.equal(V.ctxTone("irql", "PASSIVE"), null);
});

test("links: Learn pages and the map", () => {
  assert.equal(V.learnUrl("wdm/nf-wdm-probeforread.md"), "https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforread");
  assert.equal(V.learnUrl("kernel/previousmode.md"), "https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/previousmode");
  assert.equal(V.learnUrl("https://example.org/x"), "https://example.org/x");
  assert.equal(V.mapUrl("/kernel-map/view/", "I/O 관리자"), "/kernel-map/view/#I%2FO%20%EA%B4%80%EB%A6%AC%EC%9E%90");
});
