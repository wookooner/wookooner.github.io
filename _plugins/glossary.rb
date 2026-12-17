# frozen_string_literal: true

# Glossary: turns the notes in _glossary/ (an Obsidian vault) into
#   - site.data["glossary"]            → rendered by _tabs/glossary.html
#   - /assets/glossary.json            → used by the hover cards in posts
#   - /assets/kernel-map/data.json     → the graph viewer (/kernel-map/view/), notes + _data/kernel_map.yml
# and converts Obsidian [[wikilinks]] in glossary notes and posts.
#
# Content problems never fail the build: they are logged as warnings.
# Unit tests: ruby tools/test/glossary_test.rb (run from the repo root).

require "cgi"
require "date"
require "digest"
require "json"
require "yaml"

module Glossary
  KINDS = {
    "concept" => ["개념", "#7c3aed"],
    "component" => ["구성요소", "#2563eb"],
    "struct" => ["구조체", "#0891b2"],
    "field" => ["필드", "#0d9488"],
    "function" => ["함수", "#16a34a"],
    "variable" => ["변수·레지스터", "#65a30d"],
    "constant" => ["상수·매크로", "#ca8a04"],
    "type" => ["타입", "#0284c7"],
    "setting" => ["설정값", "#ea580c"],
    "file" => ["파일·모듈", "#78716c"],
    "framework" => ["프레임워크", "#4f46e5"],
    "tool" => ["도구", "#57534e"],
    "mitigation" => ["보호 기법", "#dc2626"],
    "bugclass" => ["취약점 유형", "#db2777"],
    "unknown" => ["미분류", "#6b7280"],
  }.freeze

  # Notes under this folder (generated from the official reference) are many and long: the glossary tab
  # lists them but loads their bodies from /assets/glossary-html.json when one is opened.
  LAZY_DIR = "WDK 레퍼런스"
  JSON_KEYS = %w(id title ko kind kind_label path summary defined_in aliases status url autolink).freeze
  # Element ids the Chirpy theme (and our tab page) already use; a term id must not shadow them.
  RESERVED_IDS = %w(
    access-lastmod archives avatar back-to-top breadcrumb copy-link main-wrapper mask mode-toggle
    notification page-category page-tag pageviews panel-wrapper post-list related-label related-posts
    search search-cancel search-hints search-input search-result-wrapper search-results search-trigger
    sidebar sidebar-trigger tags tail-wrapper toc toc-bar toc-popup toc-popup-close toc-popup-content
    toc-solo-trigger toc-wrapper topbar topbar-title topbar-wrapper gl-app gl-search gl-intro
  ).freeze
  # Optional front matter read by the kernel map viewer (see _glossary/_가이드.md).
  MAP_KEYS = %w(ring module memory edges decl).freeze
  INLINE = %r{(?<code>(?<ticks>`+).+?\k<ticks>)|\[\[(?<target>[^\[\]|]+?)(?:\|(?<label>[^\[\]]+?))?\]\]}.freeze
  FENCE_OPEN = %r{\A {0,3}(`{3,}|~{3,})}.freeze

  # Lookup by file name first, then by title/alias; case-insensitive; "#heading" ignored.
  class Index
    attr_reader :warnings

    def initialize(entries)
      @warnings = []
      @by_name = {}
      @by_alias = {}
      entries.each { |e| @by_name[norm(e["name"])] ||= e }
      entries.each do |e|
        ([e["title"]] + Array(e["aliases"])).compact.each do |a|
          key = norm(a)
          next if key.empty?

          owner = @by_name[key] || @by_alias[key]
          if owner && !owner.equal?(e)
            @warnings << "별칭 충돌: '#{a}' (#{e["name"]}) → '#{owner["name"]}'(으)로 연결됨"
            next
          end
          @by_alias[key] ||= e
        end
      end
    end

    def resolve(target)
      key = norm(target.to_s.split("#", 2).first)
      @by_name[key] || @by_alias[key]
    end

    private

    def norm(text)
      text.to_s.strip.downcase
    end
  end

  module_function

  def slug(name)
    s = name.to_s.downcase.gsub(%r{[^a-z0-9]+}, "-").gsub(%r{\A-|-\z}, "")
    s.empty? ? "term-#{Digest::MD5.hexdigest(name.to_s)[0, 8]}" : s
  end

  # Returns [converted_text, missing_targets]. Fenced and inline code are left alone.
  def convert_wikilinks(text, index, baseurl)
    missing = []
    fence = nil
    out = text.to_s.each_line.map do |line|
      if fence
        fence = nil if line.match?(%r{\A {0,3}#{Regexp.escape(fence[0])}{#{fence.size},}\s*\z})
        line
      elsif (m = line.match(FENCE_OPEN))
        fence = m[1]
        line
      else
        line.gsub(INLINE) do
          md = Regexp.last_match
          md[:code] || link_html(md[:target], md[:label], index, baseurl, missing)
        end
      end
    end
    [out.join, missing.uniq]
  end

  def link_html(target, label, index, baseurl, missing)
    base = target.split("#", 2).first.strip
    text = CGI.escapeHTML((label || base).strip)
    entry = index.resolve(target)
    if entry
      id = entry["id"] || slug(entry["name"])
      %(<a class="gl-link" href="#{baseurl}/glossary/##{id}" data-gl="#{id}">#{text}</a>)
    else
      missing << base
      %(<span class="gl-missing" title="아직 없는 용어">#{text}</span>)
    end
  end

  # docs: [{"path" => "Windows 커널/03 …/EPROCESS.md", "data" => front matter, "content" => markdown}]
  def build(docs, markdown:, baseurl:)
    warnings = []
    entries = make_entries(docs, baseurl, warnings)
    index = Index.new(entries)
    warnings.concat(index.warnings)
    missing = []
    entries.each { |e| link_entry(e, index, markdown, baseurl, missing) }
    add_backlinks(entries)
    {
      "terms" => entries.sort_by { |e| e["title"].downcase }.map { |e| e.reject { |k, _| k.start_with?("_") } },
      "tree" => make_tree(entries),
      "missing" => missing.uniq.sort_by(&:downcase),
      "kinds" => KINDS.transform_values { |(label, color)| { "label" => label, "color" => color } },
      "kinds_used" => kinds_used(entries),
      "warnings" => warnings,
    }.tap { |r| r["by_id"] = r["terms"].to_h { |t| [t["id"], t] } } # tree.html looks terms up by id (O(1))
  end

  # C declaration of a struct note, from _data/wdk_structs.json (copied from the WDK/SDK headers by
  # tools/wdk/extract_structs.py). Matched by the note's title, then its aliases. Opaque / private structs get
  # their symbol name only — no layout is written for them.
  # Symbol profiles (_data/symbols/*.json, tools/pdb/extract_pdb_types.py): struct layouts read from one
  # build's public PDB. Returns { "default" => id, "profiles" => [meta…], "types" => { id => { tag => layout } } },
  # newest build first; overlay `symbols.default` picks the profile shown first.
  def symbol_profiles(data, default = nil)
    profiles = (data.is_a?(Hash) ? data.values : []).select { |p| p.is_a?(Hash) && p["id"] && p["types"].is_a?(Hash) }
    return nil if profiles.empty?

    profiles = profiles.sort_by { |p| p["build"].to_s.split(/\D+/).map(&:to_i) }.reverse
    meta = profiles.map { |p| p.slice("id", "label", "module", "build", "pdb", "guid", "age", "source") }
    def_id = profiles.any? { |p| p["id"] == default } ? default : profiles.first["id"]
    { "default" => def_id, "profiles" => meta, "types" => profiles.to_h { |p| [p["id"], p["types"]] } }
  end

  # WinDbg dt-style lines for a PDB layout ("+0x1d0 UniqueProcessId : void*")
  def pdb_lines(layout)
    fields = Array(layout["fields"])
    width = [fields.map { |f| (f["depth"].to_i * 2) + f["name"].to_s.size }.max.to_i, 22].min
    fields.map do |f|
      name = (" " * (f["depth"].to_i * 2)) + f["name"].to_s
      type = f["bits"] ? "#{f["type"]}  Pos #{f["bits"][0]}, #{f["bits"][1]} Bit#{f["bits"][1] == 1 ? "" : "s"}" : f["type"]
      format("+0x%03x %-*s : %s", f["off"].to_i, width, name, type)
    end
  end

  def attach_cdecl(terms, cdecl, symbols = nil)
    return unless cdecl.is_a?(Hash) || symbols

    cdecl ||= {}
    esc = ->(x) { CGI.escapeHTML(x.to_s) }
    ver = cdecl["version"].to_s
    prof = symbols && symbols["profiles"].find { |p| p["id"] == symbols["default"] }
    ptypes = prof ? symbols["types"][prof["id"]] : {}
    terms.each do |t|
      next unless t["kind"] == "struct"

      names = [t["title"]] + Array(t["aliases"])
      kind, rec = nil
      %w(structs opaque private).each do |group|
        key = names.find { |n| cdecl.dig(group, n) }
        if key
          kind, rec = group, cdecl[group][key]
          break
        end
      end
      # a struct no header declares at all, but whose tag the profile's PDB has (_KPCR, _KAPC_STATE …)
      unless rec
        tag = names.map(&:to_s).find { |n| n.start_with?("_") && ptypes[n] }
        kind, rec = "private", { "tag" => tag } if tag
      end
      next unless rec

      sym = rec["tag"].to_s
      layout = kind == "structs" ? nil : ptypes[sym]
      meta = [rec["header"], kind == "private" ? "공개 헤더 없음" : ver].compact.reject(&:empty?).join(" · ")
      html = +%(<section class="gl-cdecl"><h3>C 선언</h3><p class="gl-muted">#{esc.(meta)})
      html << %( · 심볼 <code>#{esc.(sym)}</code> · WinDbg <code>dt nt!#{esc.(sym)}</code>) unless sym.empty?
      html << "</p>"
      case kind
      when "structs"
        html << %(<pre><code class="language-c">#{esc.(rec["decl"])}</code></pre>)
      when "opaque"
        html << %(<pre><code class="language-c">typedef struct #{esc.(sym)} *#{esc.(rec["pointer"] || "P#{sym[1..]}")};</code></pre>)
        html << %(<p>불투명(opaque) 구조체: #{esc.(rec["header"])}는 포인터 타입만 공개하고 필드를 선언하지 않는다.) +
                (layout ? " 아래 레이아웃은 공개 심볼(PDB)에서 읽은 한 빌드의 것이다.</p>" : " 레이아웃은 빌드마다 다르다 — 디버깅 중인 커널의 공개 심볼로 확인.</p>")
      else
        html << "<p>공개 헤더(WDK·SDK)에 선언이 없는 비공개 커널 구조체." +
                (layout ? " 아래 레이아웃은 공개 심볼(PDB)에서 읽은 한 빌드의 것이다.</p>" : " 필드·오프셋은 빌드마다 다르다 — 공개 심볼(ntoskrnl PDB)의 형식 이름으로 디버거에서 확인.</p>")
      end
      if layout
        html << %(<p class="gl-muted">PDB 레이아웃 · #{esc.(prof["pdb"])} #{esc.(prof["build"])}) +
                %(#{prof["label"].to_s.empty? ? "" : " (#{esc.(prof["label"])})"} · 크기 0x#{layout["size"].to_i.to_s(16)} · ) +
                %(오프셋은 이 빌드 기준, 다른 빌드에서는 달라질 수 있음</p>)
        html << %(<pre class="gl-pdb"><code>#{esc.(pdb_lines(layout).join("\n"))}</code></pre>)
      end
      t["cdecl"] = html << "</section>"
    end
  end

  def kinds_used(entries)
    counts = entries.map { |e| e["kind"] }.tally
    KINDS.filter_map do |kind, (label, color)|
      { "kind" => kind, "label" => label, "color" => color, "count" => counts[kind] } if counts[kind]
    end
  end

  def make_entries(docs, baseurl, warnings)
    used = RESERVED_IDS.to_h { |id| [id, true] }
    docs.sort_by { |d| d["path"] }.filter_map do |d|
      data = d["data"] || {}
      if data.empty?
        warnings << "#{d["path"]}: frontmatter 없음 — 건너뜀"
        next
      end
      name = File.basename(d["path"], ".*")
      kind = data["kind"].to_s
      unless KINDS.key?(kind) && kind != "unknown"
        warnings << "#{d["path"]}: kind 없음 또는 알 수 없는 값 ('#{kind}')"
        kind = "unknown"
      end
      %w(title summary).each { |k| warnings << "#{d["path"]}: #{k} 없음" if blank?(data[k]) }
      title = blank?(data["title"]) ? name : data["title"].to_s
      id = unique_id(slug(name), used)
      dirs = File.dirname(d["path"]).split("/").reject { |p| p == "." || p.empty? }
      {
        "id" => id, "name" => name, "title" => title, "ko" => data["ko"].to_s,
        "kind" => kind, "kind_label" => KINDS[kind][0],
        "aliases" => ([title, name] + Array(data["aliases"]).flatten.map(&:to_s)).reject(&:empty?).uniq,
        "summary" => data["summary"].to_s, "defined_in" => data["defined_in"].to_s,
        "status" => blank?(data["status"]) ? "draft" : data["status"].to_s,
        "autolink" => data["autolink"] != false,
        "path" => dirs.map { |p| p.sub(%r{\A\d+\s+}, "") },
        "lazy" => dirs.any? { |p| p.sub(%r{\A\d+\s+}, "") == LAZY_DIR },
        "url" => "#{baseurl}/glossary/##{id}",
        "map" => map_fields(data),
        "_dirs" => dirs, "_content" => d["content"].to_s,
        "_related" => Array(data["related"]).flatten.map(&:to_s),
      }
    end
  end

  def unique_id(base, used)
    id = base
    n = 1
    id = "#{base}-#{n += 1}" while used.key?(id)
    used[id] = true
    id
  end

  def link_entry(entry, index, markdown, baseurl, missing)
    body, body_missing = convert_wikilinks(entry["_content"], index, baseurl)
    missing.concat(body_missing)
    entry["html"] = markdown.call(body)
    entry["related"] = entry["_related"].map do |raw|
      target = raw.sub(%r{\A\s*\[\[}, "").sub(%r{\]\]\s*\z}, "").split("|", 2).first.strip
      base = target.split("#", 2).first.strip
      found = index.resolve(target)
      if found
        { "id" => found["id"], "title" => found["title"] }
      else
        missing << base
        { "missing" => base }
      end
    end
    entry["_links"] = (body.scan(%r{data-gl="([^"]+)"}).flatten +
                       entry["related"].filter_map { |r| r["id"] }).uniq - [entry["id"]]
    entry["links"] = entry["_links"]
  end

  # ring: "user" | "kernel" | "boundary"; module: one name; memory / edges: lists of strings.
  def map_fields(data)
    out = {}
    MAP_KEYS.each do |key|
      list = Array(data[key]).flatten.map { |v| v.to_s.strip }.reject(&:empty?)
      next if list.empty?

      out[key] = %w(memory edges).include?(key) ? list : list.first
    end
    out
  end

  KERNEL_MAP_TERM_KEYS = %w(id name title ko kind kind_label path summary defined_in aliases status url html links map).freeze

  # Data for the kernel map viewer: every glossary term (with rendered body and outgoing links)
  # plus the overlay from _data/kernel_map.yml, whose node bodies are rendered the same way.
  # cdecl: _data/wdk_structs.json (tools/wdk/extract_structs.py) — struct declarations copied from the WDK/SDK headers
  def kernel_map(result, overlay, markdown:, baseurl:, cdecl: nil, symbols: nil)
    index = Index.new(result["terms"])
    overlay = overlay.is_a?(Hash) ? Marshal.load(Marshal.dump(overlay)) : {}
    Array(overlay["nodes"]).each do |node|
      next unless node.is_a?(Hash) && !blank?(node["body"])

      body, = convert_wikilinks(node.delete("body").to_s, index, baseurl)
      node["html"] = markdown.call(body)
    end
    {
      "terms" => result["terms"].map { |t| t.slice(*KERNEL_MAP_TERM_KEYS) },
      "kinds" => result["kinds"],
      "overlay" => overlay,
      "glossary_url" => "#{baseurl}/glossary/",
      "cdecl" => cdecl.is_a?(Hash) ? cdecl : nil,
      "symbols" => symbols,
    }.compact
  end

  def add_backlinks(entries)
    by_id = entries.to_h { |e| [e["id"], e] }
    entries.each { |e| e["backlinks"] = [] }
    entries.each do |e|
      e["_links"].each do |id|
        by_id[id]["backlinks"] << { "id" => e["id"], "title" => e["title"] } if by_id[id]
      end
    end
  end

  def make_tree(entries)
    root = { "children" => {}, "terms" => [] }
    entries.each do |e|
      node = root
      (e["_dirs"].empty? ? ["기타"] : e["_dirs"]).each do |dir|
        node = node["children"][dir] ||= { "name" => dir.sub(%r{\A\d+\s+}, ""), "children" => {}, "terms" => [] }
      end
      node["terms"] << e
    end
    finish_nodes(root["children"])
  end

  def finish_nodes(children)
    children.sort_by { |key, _| key }.map do |_, node|
      kids = finish_nodes(node["children"])
      {
        "name" => node["name"],
        "children" => kids,
        "terms" => node["terms"].sort_by { |e| e["title"].downcase }.map { |e| e["id"] },
        "count" => node["terms"].size + kids.sum { |k| k["count"] },
      }
    end
  end

  def json_terms(terms)
    terms.map { |t| t.slice(*JSON_KEYS) }
  end

  def blank?(value)
    value.nil? || value.to_s.strip.empty?
  end
end

if defined?(Jekyll)
  module Glossary
    class << self
      attr_accessor :index
    end

    def self.front_matter(doc)
      raw = File.read(doc.path, :encoding => "UTF-8")[%r{\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\z)}m, 1]
      data = raw && YAML.safe_load(raw, :permitted_classes => [Date, Time], :aliases => false)
      data.is_a?(Hash) ? data : {}
    rescue StandardError => e
      Jekyll.logger.warn "Glossary:", "#{doc.relative_path}: frontmatter 읽기 실패 (#{e.message})"
      {}
    end

    class Generator < Jekyll::Generator
      safe true
      priority :high

      def generate(site)
        coll = site.collections["glossary"]
        return unless coll

        coll.files.each do |f|
          Jekyll.logger.warn "Glossary:", "#{f.relative_path}: frontmatter 없음 — 건너뜀" if f.extname == ".md"
        end
        md = markdown_converter(site)
        docs = coll.docs.map do |d|
          { "path" => d.relative_path.sub(%r{\A_glossary/}, ""), "data" => Glossary.front_matter(d), "content" => d.content }
        end
        result = Glossary.build(docs, :markdown => ->(s) { md.convert(s) }, :baseurl => site.baseurl.to_s)
        symbols = Glossary.symbol_profiles(site.data["symbols"], (site.data["kernel_map"] || {}).dig("symbols", "default"))
        Glossary.attach_cdecl(result["terms"], site.data["wdk_structs"], symbols)
        result["warnings"].each { |w| Jekyll.logger.warn "Glossary:", w }
        Jekyll.logger.info "Glossary:", "#{result["terms"].size}개 용어, 아직 없는 용어 #{result["missing"].size}개"
        Glossary.index = Glossary::Index.new(result["terms"])
        site.data["glossary"] = result
        site.pages << json_page(site, result)
        site.pages << lazy_html_page(site, result)
        site.pages << kernel_map_page(site, result, md, symbols)
        site.pages << kernel_trace_page(site) if site.data["kernel_trace"]
        register_tab_titles(site)
      end

      private

      # Same kramdown settings as posts, except inline code never gets line numbers
      # (site config sets kramdown.syntax_highlighter_opts.span.line_numbers: true,
      #  which renders every `code` span as a numbered table).
      # Uses KramdownParser directly: Jekyll::Converters::Markdown#convert caches output by
      # content alone, so a differently configured converter would get the posts' cached HTML.
      def markdown_converter(site)
        override = { "kramdown" => { "syntax_highlighter_opts" => { "span" => { "line_numbers" => false } } } }
        Jekyll::Converters::Markdown::KramdownParser.new(Jekyll::Utils.deep_merge_hashes(site.config, override))
      end

      # Chirpy's <title> for a tab comes only from site.data.locales[lang].tabs[title|downcase],
      # with no fallback; add our tabs' own titles instead of copying a whole locale file.
      def register_tab_titles(site)
        %w(/glossary/ /kernel-map/).each do |url|
          tab = site.collections["tabs"]&.docs&.find { |d| d.url == url }
          title = tab && tab.data["title"].to_s
          next if title.nil? || title.empty?

          (site.data["locales"] || {}).each_value do |locale|
            next unless locale.is_a?(Hash)

            (locale["tabs"] ||= {})[title.downcase] ||= title
          end
        end
      end

      def kernel_map_page(site, result, md, symbols)
        data = Glossary.kernel_map(result, site.data["kernel_map"],
                                   :markdown => ->(s) { md.convert(s) }, :baseurl => site.baseurl.to_s,
                                   :cdecl => site.data["wdk_structs"], :symbols => symbols)
        page = Jekyll::PageWithoutAFile.new(site, site.source, "assets/kernel-map", "data.json")
        page.content = JSON.generate(data)
        page.data["layout"] = nil
        page.data["render_with_liquid"] = false
        page.data["sitemap"] = false
        page
      end

      # Trace model for the separate flow/observation/tracing feature (assets/kernel-map/trace.js).
      # Passed through as-is: node names are resolved in the browser against data.json.
      def kernel_trace_page(site)
        page = Jekyll::PageWithoutAFile.new(site, site.source, "assets/kernel-map", "trace.json")
        page.content = JSON.generate(site.data["kernel_trace"])
        page.data["layout"] = nil
        page.data["render_with_liquid"] = false
        page.data["sitemap"] = false
        page
      end

      def lazy_html_page(site, result)
        page = Jekyll::PageWithoutAFile.new(site, site.source, "assets", "glossary-html.json")
        page.content = JSON.generate(result["terms"].select { |t| t["lazy"] }.to_h { |t| [t["id"], t["html"].to_s + t["cdecl"].to_s] })
        page.data["layout"] = nil
        page.data["render_with_liquid"] = false
        page.data["sitemap"] = false
        page
      end

      def json_page(site, result)
        page = Jekyll::PageWithoutAFile.new(site, site.source, "assets", "glossary.json")
        page.content = JSON.generate({ "terms" => Glossary.json_terms(result["terms"]), "kinds" => result["kinds"] })
        page.data["layout"] = nil
        page.data["render_with_liquid"] = false
        page.data["sitemap"] = false
        page
      end
    end
  end

  Jekyll::Hooks.register :posts, :pre_render do |doc|
    next unless Glossary.index

    doc.content, = Glossary.convert_wikilinks(doc.content, Glossary.index, doc.site.baseurl.to_s)
  end
end
