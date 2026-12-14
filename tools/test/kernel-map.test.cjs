// Run from the repo root: node --test tools/test/
const test = require("node:test");
const assert = require("node:assert/strict");
const M = require("../../assets/kernel-map/model.js");

function term(id, title, kind, extra) {
  return Object.assign({ id, name: title, title, kind, path: ["Windows 커널", "IO 관리자·드라이버"], summary: "", aliases: [title], links: [], map: {} }, extra || {});
}

function sample(extraOverlay, additions) {
  const data = {
    terms: [
      term("irp", "IRP", "struct", { aliases: ["IRP", "_IRP", "IoCallDriver"], links: ["mdl"] }),
      term("mdl", "MDL", "struct"),
      term("irp-mdladdress", "IRP.MdlAddress", "field"),
      term("deviceiocontrol", "DeviceIoControl", "function", { defined_in: "kernel32.dll / kernelbase.dll · Win32 API" }),
      term("ntopenfile", "NtOpenFile", "function", { defined_in: "ntoskrnl.exe · 익스포트, 사용자 모드는 ntdll.dll 스텁" }),
      term("ntoskrnl-exe", "ntoskrnl.exe", "file", { path: ["Windows 커널", "커널 구성요소"] }),
      term("afd-sys", "afd.sys", "file", { path: ["Windows 커널", "기타 서브시스템"] }),
      term("ntdll-dll", "ntdll.dll", "file", { path: ["Windows 커널", "커널 구성요소"] }),
      term("services", "Services 레지스트리 키", "setting", { path: ["Windows 커널", "설정값·레지스트리"],
        map: { memory: ["registry"], edges: ["값 [[ImagePath]]"] } }),
      term("reg-sz", "REG_SZ", "constant", { path: ["Windows 커널", "설정값·레지스트리"] }),
      term("ulong", "ULONG", "type", { path: ["Windows 커널", "커널 구성요소"] }),
    ],
    overlay: Object.assign(base(), extraOverlay || {}, {
      nodes: base().nodes.concat((extraOverlay && extraOverlay.nodes) || []),
    }),
  };
  return M.buildModel(data, additions);
}

function base() {
  return {
      anchors: [
        { ref: "ntoskrnl.exe", ring: "kernel", x: 0.5, y: 0.1 },
        { ref: "afd.sys", ring: "kernel", x: 0.1, y: 0.1 },
        { ref: "ntdll.dll", ring: "user", x: 0.5, y: 0.7 },
        { group: "grp:types", label: "기본 타입", ring: "kernel", x: 0.9, y: 0.9 },
      ],
      rules: {
        user_defined_in: "^(kernel32|kernelbase)",
        prefix: [{ pattern: "^Afd", cluster: "afd.sys" }],
        folders: { "IO 관리자·드라이버": "ntoskrnl.exe" },
        type_kinds: ["type"],
      },
      nodes: [
        { name: "IoCallDriver", type: "function", ring: "kernel", summary: "x" },
        { name: "AfdDispatch", type: "function", ring: "kernel" },
        { name: "ImagePath", type: "registry" },
        { name: "MDL", memory: ["nonpaged"] },
      ],
      edges: [["DeviceIoControl", "IoCallDriver", "시스템 콜"], ["IoCallDriver", "AfdDispatch", "MajorFunction"], ["x", "IRP", "없음"]],
      regions: [
        { id: "nonpaged", name: "Non-Paged Pool", tag: "NonPagedPoolNx", slots: [{ label: "_IRP", refs: ["_IRP"] }] },
        { id: "registry", name: "Registry Hive Mapping", slots: [] },
        { id: "images", name: "System Images", slots: [] },
        { id: "user", name: "User VA", slots: [] },
      ],
      scenarios: [{ id: "s", title: "t", steps: [{ nodes: ["DeviceIoControl", "nope"], regions: ["user"], text: "a" }] }],
      core: ["REG_SZ"],
  };
}

test("norm strips wikilink brackets, label, heading and case", () => {
  assert.equal(M.norm(" [[IRP|요청]] "), "irp");
  assert.equal(M.norm("IRP#필드"), "irp");
});

test("parseEdge reads a label and a wikilink target", () => {
  assert.deepEqual(M.parseEdge("할당 → [[IRP|_IRP]]"), { target: "IRP", label: "할당" });
  assert.deepEqual(M.parseEdge("[[MDL]]"), { target: "MDL", label: "관련" });
  assert.equal(M.parseEdge("no link"), null);
});

test("overlay nodes without a note become map-only nodes, even when a note uses the name as an alias", () => {
  const m = sample();
  const id = m.lookup.resolve("IoCallDriver");
  assert.equal(m.byId[id].source, "overlay");
  assert.equal(m.byId[id].dtype, "function");
  assert.equal(m.lookup.resolve("_IRP"), "irp");
});

test("dtype comes from kind, with registry folder concepts/constants shown as registry", () => {
  const m = sample();
  assert.equal(m.byId["ntoskrnl-exe"].dtype, "module");
  assert.equal(m.byId["reg-sz"].dtype, "registry");
  assert.equal(m.byId["irp-mdladdress"].dtype, "field");
});

test("ring: user only for user-mode DLL definitions, not for kernel services that mention ntdll", () => {
  const m = sample();
  assert.equal(m.byId["deviceiocontrol"].ring, "user");
  assert.equal(m.byId["ntopenfile"].ring, "kernel");
  assert.equal(m.byId["ntdll-dll"].ring, "user");
});

test("cluster: prefix rule, folder rule, type group, and fields follow their parent struct", () => {
  const m = sample();
  assert.equal(m.byId[m.lookup.resolve("AfdDispatch")].cluster, "afd-sys");
  assert.equal(m.byId["irp"].cluster, "ntoskrnl-exe");
  assert.equal(m.byId["ulong"].cluster, "grp:types");
  assert.equal(m.byId["irp-mdladdress"].parent, "irp");
  assert.equal(m.byId["irp-mdladdress"].cluster, "ntoskrnl-exe");
  assert.equal(m.byId["ntoskrnl-exe"].cluster, null);
});

test("regions: slots, overlay memory, note front matter and modules (.sys → images)", () => {
  const m = sample();
  assert.deepEqual(m.byId["irp"].regions, ["nonpaged"]);
  assert.deepEqual(m.byId["mdl"].regions, ["nonpaged"]);
  assert.deepEqual(m.byId["services"].regions, ["registry"]);
  assert.deepEqual(m.byId["afd-sys"].regions, ["images"]);
  assert.deepEqual(m.byId["ntdll-dll"].regions, ["user"]);
});

test("edges: labeled flows, note edges, member edges, and links not duplicating a flow", () => {
  const m = sample();
  const flow = m.edges.filter((e) => e.type === "flow").map((e) => [m.byId[e.source].title, m.byId[e.target].title, e.label]);
  assert.deepEqual(flow, [
    ["DeviceIoControl", "IoCallDriver", "시스템 콜"],
    ["IoCallDriver", "AfdDispatch", "MajorFunction"],
    ["Services 레지스트리 키", "ImagePath", "값"],
  ]);
  assert.ok(m.edges.some((e) => e.type === "member" && e.source === "irp" && e.target === "irp-mdladdress"));
  assert.ok(m.edges.some((e) => e.type === "link" && e.source === "irp" && e.target === "mdl"));
  assert.ok(m.warnings.some((w) => w.includes("x")), "an edge to an unknown node is reported");
});

test("core view = core list + flow endpoints + slots + scenarios + anchors", () => {
  const m = sample();
  const core = m.nodes.filter((n) => n.core).map((n) => n.title).sort();
  assert.ok(core.includes("REG_SZ"));
  assert.ok(core.includes("AfdDispatch"));
  assert.ok(core.includes("IRP"));
  assert.ok(core.includes("ntdll.dll"));
  assert.ok(!core.includes("ULONG"));
  assert.deepEqual(m.scenarios[0].steps[0].nodes, ["deviceiocontrol"]);
});

test("user additions add nodes and edges; front matter of a note wins over the overlay", () => {
  const m = sample({ nodes: [{ name: "Services 레지스트리 키", memory: ["nonpaged"] }] }, {
    nodes: [{ name: "AfdCreate", type: "function", ring: "kernel", cluster: "afd.sys", memory: ["nonpaged"], summary: "s" }],
    edges: [["AfdDispatch", "AfdCreate", "CREATE"]],
  });
  const id = m.lookup.resolve("AfdCreate");
  assert.equal(m.byId[id].source, "user");
  assert.equal(m.byId[id].cluster, "afd-sys");
  assert.deepEqual(m.byId[id].regions, ["nonpaged"]);
  assert.ok(m.byId[id].core);
  assert.ok(m.edges.some((e) => e.target === id && e.label === "CREATE" && e.origin === "user"));
  assert.deepEqual(m.byId["services"].regions, ["registry"]);
});

test("search ranks exact title, then aliases and prefixes; spacing-insensitive fallback", () => {
  const m = sample();
  assert.equal(M.search(m.nodes, "irp")[0].title, "IRP");
  assert.equal(M.search(m.nodes, "_irp")[0].title, "IRP");
  assert.equal(M.search(m.nodes, "IoCallDriver")[0].title, "IoCallDriver");
  assert.deepEqual(M.search(m.nodes, "services레지스트리").map((n) => n.title), ["Services 레지스트리 키"]);
  assert.deepEqual(M.search(m.nodes, "   "), []);
});

test("noteMarkdown produces a glossary note with the map fields", () => {
  const m = sample({}, { nodes: [{ name: "AfdCreate", type: "function", ring: "kernel", cluster: "afd.sys", memory: ["nonpaged"], summary: "만든다" }],
    edges: [["AfdCreate", "IRP", "읽기"]] });
  const n = m.byId[m.lookup.resolve("AfdCreate")];
  const out = m.edges.filter((e) => e.source === n.id && e.type === "flow");
  const md = M.noteMarkdown(n, out, m.byId);
  assert.match(md, /^---\ntitle: "AfdCreate"\n/);
  assert.match(md, /\nkind: function\n/);
  assert.match(md, /\nring: kernel\nmodule: "\[\[afd\.sys\]\]"\nmemory: \[nonpaged\]\nedges: \["읽기 \[\[IRP\]\]"\]\n---\n/);
});
