// Validate the trace model payload against the real map: schema, node names, and the flags each variant must produce.
// node tools/check-kernel-trace.cjs [site_dir]
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const { buildModel } = require("../assets/kernel-map/model.js");
const T = require("../assets/kernel-map/trace.js");
const site = process.argv[2] || "_site";
const m = buildModel(JSON.parse(fs.readFileSync(path.join(site, "assets/kernel-map/data.json"), "utf8")));
const { traces } = JSON.parse(fs.readFileSync(path.join(site, "assets/kernel-map/trace.json"), "utf8"));
const resolve = name => m.lookup.resolve(name);
assert.ok(traces.length, "traces");
assert.equal(new Set(traces.map(t => t.id)).size, traces.length, "trace id 중복");
const scenarios = new Set(m.scenarios.map(s => s.id));
const errors = [];
let variants = 0, ops = 0, flags = 0, crossings = 0;
for (const def of traces) {
  errors.push(...T.validate(def, { resolve }));
  if (def.scenario && !scenarios.has(def.scenario)) errors.push(def.id + ": 맵에 없는 시나리오 " + def.scenario);
  for (const v of T.variants(def)) {
    const A = T.analyze(def, v.id);
    const got = T.flagCodes(A), want = [...((def.expect || {})[v.id] || [])].sort();
    if (JSON.stringify(got) !== JSON.stringify(want))
      errors.push(`${def.id}/${v.id}: 표지 ${got.join(",") || "없음"}, 기대 ${want.join(",") || "없음"}\n    ` + A.flags.map(f => `${f.code} ${f.step}: ${f.msg}`).join("\n    "));
    if (v.mistake && !want.length) errors.push(`${def.id}/${v.id}: mistake 갈래에는 expect가 필요하다`);
    variants++; flags += A.flags.length; crossings += A.crossings.length;
    ops += A.steps.reduce((n, s) => n + s.ops.length, 0);
  }
}
assert.deepEqual(errors, []);
console.log({ traces: traces.length, variants, ops, flags, crossings });
