// Run from the repo root: node --test tools/test/
const test = require("node:test");
const assert = require("node:assert/strict");
const { buildMatcher, findMatches } = require("../../assets/glossary/tooltip.js");

const TERMS = [
  { id: "irp", aliases: ["IRP"], autolink: true },
  { id: "irp-mj-device-control", aliases: ["IRP_MJ_DEVICE_CONTROL"], autolink: true },
  { id: "eprocess", aliases: ["_EPROCESS", "EPROCESS", "PEPROCESS"], autolink: true },
  { id: "irql", aliases: ["IRQL"], autolink: false },
  { id: "pte", aliases: ["PTE", "Pt"], autolink: true },
  { id: "token", aliases: ["_TOKEN", "액세스 토큰", "토큰"], autolink: true },
];

function spans(text, seen = new Set()) {
  return findMatches(text, buildMatcher(TERMS), seen).map((m) => [text.slice(m.start, m.end), m.term.id]);
}

test("longer alias wins and the shorter one inside it is not matched", () => {
  assert.deepEqual(spans("handle IRP_MJ_DEVICE_CONTROL here"), [["IRP_MJ_DEVICE_CONTROL", "irp-mj-device-control"]]);
});

test("alias glued to identifier characters is not matched", () => {
  assert.deepEqual(spans("IRPs and myIRP and IRP_X"), []);
});

test("Korean particle right after an alias still counts as a boundary", () => {
  assert.deepEqual(spans("IRP를 보낸다"), [["IRP", "irp"]]);
});

test("symbol prefix like nt! does not block the match", () => {
  assert.deepEqual(spans("dt nt!_EPROCESS"), [["_EPROCESS", "eprocess"]]);
});

test("only the first occurrence of each term is returned, across calls sharing seen", () => {
  const seen = new Set();
  assert.deepEqual(spans("IRP then IRP", seen), [["IRP", "irp"]]);
  assert.deepEqual(spans("EPROCESS and IRP", seen), [["EPROCESS", "eprocess"]]);
});

test("autolink:false terms and aliases shorter than 3 characters are skipped", () => {
  assert.deepEqual(spans("IRQL and Pt and 토큰"), []);
});

test("matching is case-sensitive", () => {
  assert.deepEqual(spans("irp eprocess"), []);
});

test("multi-word Korean alias matches", () => {
  assert.deepEqual(spans("이 액세스 토큰은"), [["액세스 토큰", "token"]]);
});

test("exact lookup for inline code uses the same alias table", () => {
  const m = buildMatcher(TERMS);
  assert.equal(m.byAlias["PEPROCESS"].id, "eprocess");
  assert.equal(m.byAlias["IRQL"], undefined);
});
