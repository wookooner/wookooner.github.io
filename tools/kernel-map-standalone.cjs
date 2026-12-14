#!/usr/bin/env node
// Kernel map → one self-contained HTML file (D3, model.js and data inlined) that opens without a server,
// e.g. straight from disk or in an app's file preview.
//
//   bundle exec jekyll build
//   node tools/kernel-map-standalone.cjs [site_dir=_site] [out=_preview/kernel-map.html]
//
// Links to the glossary point at the published site (url: in _config.yml).
"use strict";
const fs = require("fs");
const path = require("path");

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

  const inline = (code) => `<script>\n${scriptSafe(code)}\n</script>`;
  let replaced = 0;
  page = page.replace(/<script src="[^"]*\/assets\/kernel-map\/(d3\.v7\.min\.js|model\.js)"><\/script>/g, (m, file) => {
    replaced++;
    return inline(file === "model.js" ? model : d3);
  });
  if (replaced !== 2) {
    console.error(`script 태그를 ${replaced}/2개만 찾았습니다. kernel-map.html의 <script src>를 확인하세요.`);
    process.exit(1);
  }
  // data goes right before the page script (which checks window.KERNEL_MAP_DATA)
  const dataTag = inline(`window.KERNEL_MAP_DATA = ${JSON.stringify(data)};`);
  const at = page.indexOf("<script>\n(function () {");
  if (at < 0) {
    console.error("페이지 스크립트 위치를 찾지 못했습니다.");
    process.exit(1);
  }
  page = page.slice(0, at) + dataTag + "\n" + page.slice(at);
  page = absolutize(page, base);

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, page);
  console.log(`${path.relative(process.cwd(), out)}  (${(Buffer.byteLength(page) / 1024 / 1024).toFixed(2)} MB, 용어 ${data.terms.length}개)`);
}

if (require.main === module) build();
module.exports = { scriptSafe, absolutize };
