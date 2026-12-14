#!/usr/bin/env node
// Kernel map → one self-contained HTML file (D3, model.js and data inlined) that opens without a server,
// e.g. straight from disk or in an app's file preview.
//
//   bundle exec jekyll build
//   node tools/kernel-map-standalone.cjs [site_dir=_site] [out=_preview/kernel-map.html]
//
// Links to the glossary point at the published site (url: in _config.yml).
//
// D3, model.js, the data and the page script travel as one gzip+base64 payload (~0.4 MB instead of
// ~1.3 MB) that a small loader unpacks with DecompressionStream. Some file previews only read the first
// part of a big file; the loader checks the payload length and says so instead of hanging on "불러오는 중".
"use strict";
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");

const siteDir = path.resolve(process.argv[2] || "_site");
const out = path.resolve(process.argv[3] || path.join("_preview", "kernel-map.html"));

function read(rel) {
  const p = path.join(siteDir, rel);
  if (!fs.existsSync(p)) {
    console.error(`없음: ${p}\n먼저 'bundle exec jekyll build'로 사이트를 빌드하세요.`);
    process.exit(1);
  }
  return fs.readFileSync(p, "utf8");
}

/** Text that is safe inside <script>…</script>. */
function scriptSafe(text) {
  return text.replace(/<\/(script)/gi, "<\\/$1").replace(/<!--/g, "<\\!--");
}

function siteUrl() {
  try {
    const m = fs.readFileSync("_config.yml", "utf8").match(/^url:\s*["']?([^"'\s#]+)/m);
    return m ? m[1].replace(/\/$/, "") : "";
  } catch (e) {
    return "";
  }
}

/** href="/x" → href="https://site/x" (not "//host" protocol-relative links). */
function absolutize(html, base) {
  return base ? html.replace(/(href=")\/(?!\/)/g, `$1${base}/`) : html;
}

function build() {
  const base = siteUrl();
  let page = read("kernel-map/view/index.html");
  const d3 = read("assets/kernel-map/d3.v7.min.js");
  const model = read("assets/kernel-map/model.js");
  const data = JSON.parse(read("assets/kernel-map/data.json"));

  for (const t of data.terms) {
    if (t.html) t.html = absolutize(t.html, base);
    if (t.url && t.url.startsWith("/")) t.url = base + t.url;
  }
  for (const n of (data.overlay && data.overlay.nodes) || []) {
    if (n.html) n.html = absolutize(n.html, base);
  }
  if (data.glossary_url && data.glossary_url.startsWith("/")) data.glossary_url = base + data.glossary_url;

  let replaced = 0;
  page = page.replace(/<script src="[^"]*\/assets\/kernel-map\/(d3\.v7\.min\.js|model\.js)"><\/script>\n?/g, () => {
    replaced++;
    return "";
  });
  if (replaced !== 2) {
    console.error(`script 태그를 ${replaced}/2개만 찾았습니다. kernel-map.html의 <script src>를 확인하세요.`);
    process.exit(1);
  }
  const at = page.indexOf("<script>\n(function () {");
  const end = at < 0 ? -1 : page.indexOf("</script>", at);
  if (end < 0) {
    console.error("페이지 스크립트 위치를 찾지 못했습니다.");
    process.exit(1);
  }
  const pageScript = page.slice(at + "<script>".length, end);
  // order matters: d3 and the model first, then the data the page script checks (window.KERNEL_MAP_DATA)
  const bundle = [d3, model, `window.KERNEL_MAP_DATA = ${JSON.stringify(data)};`, pageScript].join("\n;\n");
  const payload = zlib.gzipSync(Buffer.from(bundle, "utf8"), { level: 9 }).toString("base64");
  const loader = `<script>\n${loaderSource(payload.length)}\n</script>\n` +
    `<script type="application/octet-stream" id="km-payload">${payload}</script>`;
  page = absolutize(page.slice(0, at), base) + loader + absolutize(page.slice(end + "</script>".length), base);

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, page);
  console.log(`${path.relative(process.cwd(), out)}  (${(Buffer.byteLength(page) / 1024 / 1024).toFixed(2)} MB, 용어 ${data.terms.length}개)`);
}

/** Runs before the payload is parsed, acts on DOMContentLoaded. */
function loaderSource(expectLen) {
  return `(function () {
  var EXPECT = ${expectLen};
  function say(msg) { var l = document.getElementById("km-loading"); if (l) l.textContent = msg; }
  function kb(n) { return Math.round(n * 3 / 4 / 1024) + " KB"; }
  document.addEventListener("DOMContentLoaded", function () {
    var el = document.getElementById("km-payload");
    var b64 = el ? el.textContent.replace(/\\s+/g, "") : "";
    if (b64.length !== EXPECT) {
      say("파일이 끝까지 읽히지 않았습니다 (데이터 " + kb(b64.length) + " / " + kb(EXPECT) + "). " +
        "이 미리보기가 큰 파일을 잘라서 연 것입니다. 파일을 내려받아 Chrome·Edge 등 브라우저로 여세요.");
      return;
    }
    if (!window.DecompressionStream) { say("이 브라우저는 DecompressionStream을 지원하지 않습니다. 최신 Chrome·Edge·Firefox·Safari로 여세요."); return; }
    say("압축 푸는 중…");
    var bin = atob(b64), bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text().then(function (code) {
      var s = document.createElement("script");
      s.textContent = code;
      document.body.appendChild(s);
    }).catch(function (e) { say("압축 해제 실패: " + e.message); });
  });
})();`;
}

if (require.main === module) build();
module.exports = { scriptSafe, absolutize };
