// Validate the actual Jekyll payload, including YAML references and WDK field ownership.
// node tools/check-kernel-map.cjs [site_dir]
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const { buildModel } = require("../assets/kernel-map/model.js");
const data = JSON.parse(fs.readFileSync(path.join(process.argv[2] || "_site", "assets/kernel-map/data.json"), "utf8"));
const m = buildModel(data);
assert.deepEqual(m.warnings, []);
const node = name => {
  const result = m.byId[m.lookup.resolve(name)];
  assert.ok(result, name);
  return result;
};
const flows = new Map(m.edges.filter(e => e.type === "flow").map(e => [e.key, e]));
for (const [from, to, label, ref] of data.overlay.edges) {
  const key = node(from).id + ">" + node(to).id;
  const edge = flows.get(key);
  assert.ok(edge?.statements.some(s => s.label === label && s.ref === (ref || "")), key + " " + label);
  if (ref) assert.ok(edge.refs.includes(ref), key + " " + ref);
}
for (const owner of ["IO_STACK_LOCATION", "DRIVER_OBJECT"]) {
  const field = node(owner + ".MajorFunction");
  assert.equal(field.parent, node(owner).id);
  const decl = data.cdecl.structs[owner].fields.find(f => f.path === "MajorFunction").decl;
  assert.match(decl, owner === "DRIVER_OBJECT" ? /PDRIVER_DISPATCH\s+MajorFunction\[/ : /UCHAR\s+MajorFunction;/);
}
assert.ok(!flows.has(node("IO_STACK_LOCATION").id + ">" + node("DRIVER_OBJECT.MajorFunction").id));
for (const name of ["IRP.UserBuffer", "Type3InputBuffer"]) {
  const facts = node(name).memoryFacts;
  assert.ok(facts.some(f => f.role === "storage" && f.inheritedFrom && f.region === "nonpaged"), name);
  assert.ok(facts.some(f => f.role === "points" && f.region === "user"), name);
}
assert.ok(!node("UNICODE_STRING").regions.includes("paged"));
assert.ok(node("UNICODE_STRING.Buffer").memoryFacts.some(f => f.role === "points" && f.region === null));
for (const r of m.regions) {
  const ids = m.nodes.filter(n => n.memoryFacts.some(f => f.region === r.id)).map(n => n.id);
  assert.deepEqual(r.nodeIds, ids);
}
const lifecycles = ["io-allocate-irp-lifecycle", "mm-mdl-lifecycle", "mm-section-view",
  "mm-nonpaged-mdl", "mm-io-space", "mm-pages-for-mdl", "mm-pool-alloc-free"];
for (const id of lifecycles) {
  const steps = m.scenarios.find(s => s.id === id).steps;
  assert.ok(steps.length && steps.every(s => s.state && s.explicitRegions && s.source), id);
  assert.deepEqual(steps.at(-1).regions, [], id);
}
const view = m.scenarios.find(s => s.id === "mm-section-view").steps;
const close = view.find(s => s.nodes.includes(node("ZwClose").id));
assert.deepEqual(close.regions, ["user"]);
assert.equal(close.state.섹션핸들, "닫힘");
assert.equal(close.state.뷰, "매핑 유지");
assert.equal(view.at(-1).state.뷰, "해제됨");
const steps = m.scenarios.flatMap(s => s.steps);
console.log({
  nodes: m.nodes.length, core: m.nodes.filter(n => n.core).length,
  flows: flows.size, withRefs: [...flows.values()].filter(e => e.refs.length).length,
  relations: data.overlay.memory_relations.length,
  direct: m.nodes.filter(n => n.directRegions.length).length,
  withRegion: m.nodes.filter(n => n.regions.length).length,
  steps: steps.length, withState: steps.filter(s => s.state).length,
  withSource: steps.filter(s => s.source).length,
  withStateOrRegion: steps.filter(s => s.state || s.regions.length).length,
});
