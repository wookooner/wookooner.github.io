// Run from the repo root: node --test tools/test/
const test = require("node:test");
const assert = require("node:assert/strict");
const { matchText } = require("../../assets/glossary/page.js");

const EPROCESS = "_EPROCESS EPROCESS PEPROCESS 실행부 프로세스 블록 프로세스 하나를 나타내는 커널 객체";

test("empty or blank query matches every term", () => {
  assert.equal(matchText(EPROCESS, ""), true);
  assert.equal(matchText(EPROCESS, "   "), true);
});

test("matches a case-insensitive substring of any field", () => {
  assert.equal(matchText(EPROCESS, "peproc"), true);
  assert.equal(matchText(EPROCESS, "커널 객체"), true);
});

test("every word of the query must appear", () => {
  assert.equal(matchText(EPROCESS, "eprocess 실행부"), true);
  assert.equal(matchText(EPROCESS, "eprocess 토큰"), false);
});

test("non-matching query is rejected", () => {
  assert.equal(matchText(EPROCESS, "IRQL"), false);
});
