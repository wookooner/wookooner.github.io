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

test("a field inherits storage only, independently of nested pointer targets and legacy tags", () => {
  const child = term("ptr", "S.U.ptr", "field");
  const m = M.buildModel({
    terms: [child, term("u", "S.U", "field"), term("s", "S", "struct", { map: { memory: ["images"] } })],
    overlay: {
      regions: base().regions.map(({ id }) => ({ id })),
      memory_relations: [
        { node: "S", role: "storage", region: "nonpaged", target: "S", when: "allocated", source: "kernel/a.md" },
        { node: "S.U", role: "points", region: "registry", target: "key", when: "example", source: "kernel/b.md" },
        { node: child.title, role: "points", region: "user", target: "buffer", when: "example", source: "kernel/c.md" },
      ],
    },
  });
  assert.deepEqual(m.warnings, []);
  assert.deepEqual(m.byId.ptr.regions, ["nonpaged", "user"]);
  assert.deepEqual(m.byId.ptr.directRegions, ["user"]);
  assert.equal(m.byId.ptr.memoryFacts[0].inheritedFrom, "s");
  assert.equal(m.byId.ptr.memoryFacts[0].source, "kernel/a.md");
  const r = m.regions.find(r => r.id === "nonpaged");
  assert.equal(r.inheritedCount, 2);
  assert.deepEqual(r.nodeIds, ["ptr", "u", "s"]);
  assert.match(M.noteMarkdown(m.byId.ptr, [], m.byId), /memory: \[user\]/);
});

test("explicit empty step suppresses static memory, even on a direct jump to release", () => {
  const m = sample({ scenarios: [{ id: "life", steps: [
    { nodes: ["IRP"] },
    { nodes: ["IRP"], regions: [], state: { IRP: "released" }, source: "kernel/a.md" },
  ] }] });
  const [live, end] = m.scenarios[0].steps;
  assert.deepEqual(live.regions, ["nonpaged"]);
  assert.equal(live.explicitRegions, false);
  assert.deepEqual(end.regions, []);
  assert.equal(end.explicitRegions, true);
  assert.equal(end.state.IRP, "released");
});

test("source metadata and duplicate claims cannot change the curated view", () => {
  const pair = ["NtOpenFile", "IoCallDriver"];
  const m = sample({ core_flows: false, edges: [
    [...pair, "first"], [...pair, "second", "kernel/a.md"],
    [...pair, "third", "kernel/b.md"], [...pair, "second", "kernel/a.md"],
  ] });
  const flows = m.edges.filter(e => e.type === "flow" && e.source === "ntopenfile");
  assert.equal(flows.length, 1);
  assert.deepEqual(flows[0].refs, ["kernel/a.md", "kernel/b.md"]);
  assert.equal(flows[0].statements[1].label, "second");
  assert.equal(flows[0].statements[0].ref, "");
  assert.equal(m.byId.ntopenfile.core, false);
  assert.equal(sample({ edges: [[...pair, "sourced", "kernel/a.md"]] }).byId.ntopenfile.core, true);
});

test("invalid memory data, wrong field owners and contradictory scenario references are reported", () => {
  const m = sample({
    edges: [["MDL", "IRP.MdlAddress", "field"]],
    memory_relations: [
      { node: "IRP", role: "storage", region: "missing", target: "x", when: "test", source: "kernel/a.md" },
      { node: "IRP", role: "points", to: "missing", when: "test", source: "kernel/a.md" },
      { node: "IRP", role: "storage", region: "user", target: "x" },
    ],
    scenarios: [{ id: "bad", steps: [{ nodes: ["IRP"], regions: ["missing"], state: { x: "live" } }] }],
  });
  assert.equal(m.warnings.filter(w => w.startsWith("memory_relations")).length, 3);
  assert.ok(m.warnings.some(w => w.includes("필드 소유자")));
  assert.equal(m.warnings.filter(w => w.startsWith("scenario bad")).length, 2);
  assert.deepEqual(m.scenarios[0].steps[0].regions, []);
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

// ── declaration boxes ──────────────────────────────────────────────────────
const DECL = {
  declarations: {
    sources: [
      { id: "wdm", label: "wdm.h", tier: "wdk" },
      { id: "win32", label: "Win32 API", tier: "sdk" },
      { id: "native", label: "Native API", tier: "native" },
      { id: "private", label: "비공개 내부", tier: "private" },
    ],
    rules: [
      { defined_in: "비공개|내부", source: "private" },
      { defined_in: "^(kernel32|kernelbase)", source: "win32" },
      { defined_in: "wdm\\.h", source: "wdm" },
      { name: "^(Nt|Zw)[A-Z]", source: "native" },
    ],
    sdk_headers: ["winnt.h"],
  },
};

test("declaration source: rules, header capture, set.decl, non-declarations", () => {
  const m = sample(Object.assign({}, DECL, { nodes: [
    { name: "IRP", decl: "wdm" },                 // explicit source id
    { name: "ULONG", decl: "winnt.h" },           // explicit header → SDK tier
    { name: "AfdDispatch", decl: "private" },
  ] }));
  const by = (t) => m.nodes.find((n) => n.title === t);
  assert.equal(by("IRP").decl, "wdm");
  assert.equal(by("DeviceIoControl").decl, "win32");
  assert.equal(by("NtOpenFile").decl, "native");          // name rule
  assert.equal(by("AfdDispatch").decl, "private");
  assert.equal(by("ULONG").decl, "h:winnt.h");
  assert.equal(m.sources["h:winnt.h"].tier, "sdk");
  assert.equal(by("ImagePath").decl, "registry");
  // modules and anchors stay bubbles: no declaration, no box
  assert.equal(by("ntoskrnl.exe").decl, null);
  assert.equal(by("afd.sys").box, null);
  assert.deepEqual(m.warnings.filter((w) => /선언 출처/.test(w)), []);
});

test("declaration source: header in defined_in; unknown source warns", () => {
  const m = sample(Object.assign({}, DECL, { nodes: [{ name: "IoCallDriver", decl: "nope" }] }));
  const mdl = m.nodes.find((n) => n.title === "MDL");
  assert.equal(mdl.decl, "unknown");
  assert.ok(m.warnings.some((w) => /IoCallDriver.*nope/.test(w)));
  const m2 = sample(DECL);
  // a defined_in that names a header it has no rule for → its own WDK box
  const data = { terms: [term("x", "KeFoo", "function", { defined_in: "ntddk.h 선언" })], overlay: Object.assign(base(), DECL) };
  const m3 = M.buildModel(data, {});
  const kf = m3.nodes.find((n) => n.title === "KeFoo");
  assert.equal(kf.decl, "h:ntddk.h");
  assert.equal(m3.sources["h:ntddk.h"].tier, "wdk");
  assert.ok(m2.tiers.private && m2.tiers.unknown);
});

test("boxes: source × cluster × ring; fields follow their struct", () => {
  const m = sample(Object.assign({}, DECL, { nodes: [{ name: "IRP", decl: "wdm" }] }));
  const irp = m.nodes.find((n) => n.title === "IRP");
  const fld = m.nodes.find((n) => n.title === "IRP.MdlAddress");
  assert.equal(fld.parent, irp.id);
  assert.equal(fld.decl, "wdm");
  assert.equal(fld.box, irp.box);
  const box = m.boxes[irp.box];
  assert.equal(box.source, "wdm");
  assert.equal(box.tier, "wdk");
  assert.equal(box.ring, "kernel");
  assert.ok(box.members.includes(irp.id) && box.members.includes(fld.id));
  // every boxed node is in exactly the box it names
  m.nodes.forEach((n) => { if (n.box) assert.ok(m.boxes[n.box].members.includes(n.id)); });
  const dic = m.nodes.find((n) => n.title === "DeviceIoControl");
  assert.equal(m.boxes[dic.box].ring, "user");
});

test("field parent from prose: \"X의 필드\"", () => {
  const data = {
    terms: [term("irp", "IRP", "struct"), term("sb", "SystemBuffer", "field", { defined_in: "IRP의 필드 (AssociatedIrp union)" })],
    overlay: base(),
  };
  const m = M.buildModel(data, {});
  assert.equal(m.byId.sb.parent, "irp");
});

test("additions carry decl, and noteMarkdown writes it", () => {
  const m = sample(DECL, { nodes: [{ name: "AfdNew", type: "function", cluster: "afd.sys", decl: "private" }], edges: [] });
  const n = m.nodes.find((x) => x.title === "AfdNew");
  assert.equal(n.decl, "private");
  assert.match(M.noteMarkdown(n, [], m.byId), /^decl: private$/m);
});

test("core may be grouped by area: every group's names count, unknown names are reported", () => {
  const m = sample({ core: { "I/O 관리자": ["MDL"], "구성 관리자": ["REG_SZ", "없는노드"] } });
  const core = m.nodes.filter((n) => n.core).map((n) => n.title);
  assert.ok(core.includes("MDL"));
  assert.ok(core.includes("REG_SZ"));
  assert.ok(m.warnings.some((w) => w.includes("없는노드")));
});
