# Run from the repo root: ruby tools/test/glossary_test.rb
# (Loads via Dir.pwd: on Windows, require_relative/__dir__ go through File.realpath,
#  which mangles non-ASCII folder names such as OneDrive's "ドキュメント".)
require "minitest/autorun"
require File.join(Dir.pwd, "_plugins", "glossary")

class SlugTest < Minitest::Test
  def test_ascii_name_is_lowercased
    assert_equal "eprocess", Glossary.slug("EPROCESS")
  end

  def test_dots_and_spaces_become_single_hyphens
    assert_equal "ntoskrnl-exe", Glossary.slug("ntoskrnl.exe")
    assert_equal "nt-vs-zw", Glossary.slug("Nt vs Zw")
    assert_equal "irp-mj-codes", Glossary.slug("IRP_MJ codes")
  end

  def test_non_ascii_name_falls_back_to_stable_hash
    id = Glossary.slug("사용자 모드")
    assert_match(/\Aterm-[0-9a-f]{8}\z/, id)
    assert_equal id, Glossary.slug("사용자 모드")
  end
end

class IndexTest < Minitest::Test
  def setup
    @index = Glossary::Index.new([
      { "name" => "EPROCESS", "title" => "_EPROCESS", "aliases" => ["PEPROCESS"] },
      { "name" => "IRP", "title" => "IRP", "aliases" => [] },
      { "name" => "TOKEN", "title" => "_TOKEN", "aliases" => ["Token"] },
      { "name" => "Token stealing", "title" => "Token stealing", "aliases" => ["TOKEN", "토큰 탈취"] },
    ])
  end

  def test_resolves_filename_ignoring_case
    assert_equal "EPROCESS", @index.resolve("eprocess")["name"]
  end

  def test_resolves_title_and_alias
    assert_equal "EPROCESS", @index.resolve("_EPROCESS")["name"]
    assert_equal "EPROCESS", @index.resolve("PEPROCESS")["name"]
    assert_equal "Token stealing", @index.resolve("토큰 탈취")["name"]
  end

  def test_ignores_heading_part
    assert_equal "IRP", @index.resolve("IRP#주요 필드")["name"]
  end

  def test_filename_wins_over_another_notes_alias
    assert_equal "TOKEN", @index.resolve("TOKEN")["name"]
  end

  def test_unknown_target_is_nil
    assert_nil @index.resolve("PspCidTable")
  end

  def test_reports_alias_collision_between_different_notes
    assert(@index.warnings.any? { |w| w.include?("TOKEN") && w.include?("Token stealing") })
  end

  def test_own_alias_matching_own_filename_is_not_a_collision
    refute(@index.warnings.any? { |w| w.include?("Token") && !w.include?("Token stealing") })
  end
end

class ConvertWikilinksTest < Minitest::Test
  def setup
    @index = Glossary::Index.new([
      { "name" => "EPROCESS", "title" => "_EPROCESS", "aliases" => [] },
      { "name" => "IRP", "title" => "IRP", "aliases" => [] },
    ])
  end

  def convert(text, baseurl = "")
    Glossary.convert_wikilinks(text, @index, baseurl)
  end

  def test_plain_link_becomes_anchor_with_written_text
    out, missing = convert("see [[EPROCESS]] now")
    assert_equal 'see <a class="gl-link" href="/glossary/#eprocess" data-gl="eprocess">EPROCESS</a> now', out
    assert_equal [], missing
  end

  def test_label_after_pipe_is_shown
    out, = convert("[[EPROCESS|_EPROCESS 구조체]]")
    assert_includes out, ">_EPROCESS 구조체</a>"
  end

  def test_heading_target_links_to_term
    out, = convert("[[IRP#주요 필드]]")
    assert_includes out, 'href="/glossary/#irp"'
    assert_includes out, ">IRP</a>"
  end

  def test_missing_target_is_plain_span_and_reported_once
    out, missing = convert("[[PspCidTable]] and [[PspCidTable|again]]")
    assert_includes out, '<span class="gl-missing" title="아직 없는 용어">PspCidTable</span>'
    refute_includes out, "<a "
    assert_equal ["PspCidTable"], missing
  end

  def test_backtick_fenced_code_is_untouched
    text = "```bash\nif [[ -f x ]]; then echo [[EPROCESS]]; fi\n```\n"
    out, missing = convert(text)
    assert_equal text, out
    assert_equal [], missing
  end

  def test_tilde_fenced_code_is_untouched
    text = "~~~\n[[EPROCESS]]\n~~~\nafter [[IRP]]"
    out, = convert(text)
    assert out.start_with?("~~~\n[[EPROCESS]]\n~~~\n")
    assert_includes out, 'href="/glossary/#irp"'
  end

  def test_inline_code_is_untouched
    text = "write `[[EPROCESS]]` literally"
    out, = convert(text)
    assert_equal text, out
  end

  def test_baseurl_is_prefixed
    out, = convert("[[IRP]]", "/blog")
    assert_includes out, 'href="/blog/glossary/#irp"'
  end

  def test_label_is_html_escaped
    out, = convert("[[IRP|<b>x</b>]]")
    assert_includes out, "&lt;b&gt;x&lt;/b&gt;"
  end
end

class BuildTest < Minitest::Test
  MD = ->(s) { "<p>#{s.strip}</p>" }

  def doc(path, data, content = "")
    { "path" => path, "data" => data, "content" => content }
  end

  def build(docs)
    Glossary.build(docs, markdown: MD, baseurl: "")
  end

  def sample
    build([
      doc("Windows 커널/03 프로세스·스레드/EPROCESS.md",
          { "title" => "_EPROCESS", "kind" => "struct", "summary" => "프로세스 객체",
            "aliases" => ["PEPROCESS"], "related" => ["[[TOKEN]]", "[[Nope]]"] },
          "[[TOKEN]]을 가리킨다"),
      doc("Windows 커널/07 보안/TOKEN.md",
          { "title" => "_TOKEN", "kind" => "struct", "summary" => "액세스 토큰" }),
      doc("Windows 커널/01 CPU·실행 모드/IRQL.md",
          { "title" => "IRQL", "kind" => "concept", "summary" => "인터럽트 우선순위", "autolink" => false }),
    ])
  end

  def term(result, id)
    result["terms"].find { |t| t["id"] == id }
  end

  def test_path_drops_file_and_numeric_prefix
    assert_equal ["Windows 커널", "프로세스·스레드"], term(sample, "eprocess")["path"]
  end

  def test_defaults_status_and_autolink
    t = term(sample, "eprocess")
    assert_equal "draft", t["status"]
    assert_equal true, t["autolink"]
    assert_equal false, term(sample, "irql")["autolink"]
  end

  def test_kind_label_and_url
    t = term(sample, "eprocess")
    assert_equal "구조체", t["kind_label"]
    assert_equal "/glossary/#eprocess", t["url"]
  end

  def test_aliases_include_title_and_name_without_duplicates
    assert_equal ["_EPROCESS", "EPROCESS", "PEPROCESS"], term(sample, "eprocess")["aliases"]
  end

  def test_body_wikilinks_converted_before_markdown
    assert_includes term(sample, "eprocess")["html"], 'href="/glossary/#token"'
    assert term(sample, "eprocess")["html"].start_with?("<p>")
  end

  def test_related_resolved_or_marked_missing
    assert_equal [{ "id" => "token", "title" => "_TOKEN" }, { "missing" => "Nope" }],
                 term(sample, "eprocess")["related"]
  end

  def test_missing_list_collects_unresolved_targets
    assert_equal ["Nope"], sample["missing"]
  end

  def test_backlinks_from_body_and_related_without_duplicates
    assert_equal [{ "id" => "eprocess", "title" => "_EPROCESS" }], term(sample, "token")["backlinks"]
  end

  def test_tree_nests_folders_in_prefix_order_and_lists_term_ids
    root = sample["tree"]
    assert_equal ["Windows 커널"], root.map { |n| n["name"] }
    kids = root[0]["children"]
    assert_equal ["CPU·실행 모드", "프로세스·스레드", "보안"], kids.map { |n| n["name"] }
    assert_equal ["eprocess"], kids[1]["terms"]
  end

  def test_doc_without_front_matter_is_skipped_with_warning
    r = build([doc("Untitled.md", {})])
    assert_equal [], r["terms"]
    assert(r["warnings"].any? { |w| w.include?("Untitled.md") })
  end

  def test_missing_required_fields_warn_but_keep_term
    r = build([doc("A/Foo.md", { "summary" => "x" })])
    t = r["terms"][0]
    assert_equal "Foo", t["title"]
    assert_equal "unknown", t["kind"]
    assert_equal "미분류", t["kind_label"]
    assert(r["warnings"].any? { |w| w.include?("Foo.md") && w.include?("kind") })
  end

  def test_duplicate_ids_get_suffix
    r = build([doc("A/Nt vs Zw.md", { "title" => "a", "kind" => "concept", "summary" => "x" }),
               doc("B/nt-vs-zw.md", { "title" => "b", "kind" => "concept", "summary" => "y" })])
    assert_equal ["nt-vs-zw", "nt-vs-zw-2"], r["terms"].map { |t| t["id"] }.sort
  end

  # htmlproofer skips the glossary tab (thousands of #id links make it crawl), so the ids the page
  # links to are checked here: tree entries, related chips, backlinks and body links all resolve.
  def test_every_id_the_page_links_to_exists
    r = sample
    ids = r["terms"].map { |t| t["id"] }
    assert_equal ids.sort, r["by_id"].keys.sort
    walk = ->(nodes) { nodes.flat_map { |n| n["terms"] + walk.call(n["children"]) } }
    assert_empty walk.call(r["tree"]) - ids
    r["terms"].each do |t|
      assert_empty t["related"].filter_map { |x| x["id"] } - ids
      assert_empty t["backlinks"].map { |b| b["id"] } - ids
      assert_empty t["links"] - ids
    end
  end

  def test_reference_folder_notes_are_marked_lazy
    r = build([doc("Windows 커널/12 WDK 레퍼런스/01 IO 관리자/IoCallDriver.md",
                   { "title" => "IoCallDriver", "kind" => "function", "summary" => "IRP 전송" }),
               doc("Windows 커널/05 IO/IRP.md", { "title" => "IRP", "kind" => "struct", "summary" => "요청 패킷" })])
    assert term(r, "iocalldriver")["lazy"]
    refute term(r, "irp")["lazy"]
  end

  def test_tree_nodes_count_terms_in_whole_subtree
    r = build([doc("W/01 A/x.md", { "title" => "x", "kind" => "concept", "summary" => "s" }),
               doc("W/01 A/y.md", { "title" => "y", "kind" => "concept", "summary" => "s" }),
               doc("W/02 B/z.md", { "title" => "z", "kind" => "struct", "summary" => "s" })])
    assert_equal 3, r["tree"][0]["count"]
    assert_equal [2, 1], r["tree"][0]["children"].map { |n| n["count"] }
  end

  def test_kinds_used_lists_only_present_kinds_in_kind_order_with_counts
    used = sample["kinds_used"]
    assert_equal %w(concept struct), used.map { |k| k["kind"] }
    assert_equal [1, 2], used.map { |k| k["count"] }
    assert_equal "구조체", used[1]["label"]
  end

  def test_ids_never_collide_with_theme_element_ids
    r = build([doc("A/search.md", { "title" => "search", "kind" => "concept", "summary" => "x" })])
    assert_equal "search-2", r["terms"][0]["id"]
  end

  def test_json_terms_omit_heavy_fields
    j = Glossary.json_terms(sample["terms"])
    refute j[0].key?("html")
    refute j[0].key?("related")
    refute j[0].key?("backlinks")
    assert j[0].key?("summary")
  end
end

class KernelMapTest < Minitest::Test
  MD = ->(s) { "<p>#{s.strip}</p>" }

  def doc(path, data, content = "")
    { "path" => path, "data" => data, "content" => content }
  end

  def result
    Glossary.build([
      doc("W/05 IO/IRP.md",
          { "title" => "IRP", "kind" => "struct", "summary" => "요청 패킷",
            "ring" => "kernel", "module" => "[[ntoskrnl.exe]]", "memory" => "nonpaged",
            "edges" => ["포함 [[IO_STACK_LOCATION]]", ""], "related" => ["[[MDL]]"] },
          "[[MDL]]을 쓴다"),
      doc("W/05 IO/MDL.md", { "title" => "MDL", "kind" => "struct", "summary" => "페이지 목록" }),
    ], markdown: MD, baseurl: "")
  end

  def test_map_front_matter_is_kept_as_strings_and_lists
    irp = result["terms"].find { |t| t["id"] == "irp" }
    assert_equal({ "ring" => "kernel", "module" => "[[ntoskrnl.exe]]", "memory" => ["nonpaged"],
                   "edges" => ["포함 [[IO_STACK_LOCATION]]"] }, irp["map"])
    assert_equal({}, result["terms"].find { |t| t["id"] == "mdl" }["map"])
  end

  def test_terms_carry_outgoing_links_without_duplicates
    assert_equal ["mdl"], result["terms"].find { |t| t["id"] == "irp" }["links"]
  end

  def test_kernel_map_keeps_body_and_links_and_renders_overlay_bodies
    overlay = { "nodes" => [{ "name" => "IoCallDriver", "body" => "see [[IRP]]" }, { "name" => "x" }],
                "edges" => [%w(a b c)] }
    data = Glossary.kernel_map(result, overlay, markdown: MD, baseurl: "/blog")
    irp = data["terms"].find { |t| t["id"] == "irp" }
    assert_includes irp["html"], "data-gl=\"mdl\""
    assert_equal ["mdl"], irp["links"]
    refute irp.key?("backlinks")
    node = data["overlay"]["nodes"][0]
    refute node.key?("body")
    assert_includes node["html"], 'href="/blog/glossary/#irp"'
    assert_equal [%w(a b c)], data["overlay"]["edges"]
    assert_equal "/blog/glossary/", data["glossary_url"]
    assert overlay["nodes"][0].key?("body"), "the site's data must not be modified"
  end

  def test_kernel_map_without_overlay_is_still_valid
    data = Glossary.kernel_map(result, nil, markdown: MD, baseurl: "")
    assert_equal({}, data["overlay"])
    assert_equal 2, data["terms"].size
  end
end

class CdeclTest < Minitest::Test
  CDECL = {
    "version" => "WDK 1",
    "structs" => { "_IRP" => { "tag" => "_IRP", "header" => "wdm.h", "decl" => "typedef struct _IRP {\n    PMDL MdlAddress;\n} IRP, *PIRP;" } },
    "opaque" => { "_EPROCESS" => { "tag" => "_EPROCESS", "pointer" => "PEPROCESS", "header" => "wdm.h" } },
    "private" => { "_TOKEN" => { "tag" => "_TOKEN" } },
  }.freeze

  def term(title, kind, aliases = [])
    { "title" => title, "kind" => kind, "aliases" => [title] + aliases }
  end

  def test_struct_gets_the_header_declaration_and_its_symbol_through_an_alias
    t = term("IRP", "struct", ["_IRP"])
    Glossary.attach_cdecl([t], CDECL)
    assert_includes t["cdecl"], "PMDL MdlAddress;"
    assert_includes t["cdecl"], "dt nt!_IRP"
    assert_includes t["cdecl"], "wdm.h"
  end

  def test_opaque_and_private_structs_get_no_layout
    e = term("_EPROCESS", "struct")
    k = term("_TOKEN", "struct")
    Glossary.attach_cdecl([e, k], CDECL)
    assert_includes e["cdecl"], "typedef struct _EPROCESS *PEPROCESS;"
    assert_includes e["cdecl"], "불투명"
    assert_includes k["cdecl"], "dt nt!_TOKEN"
    refute_includes k["cdecl"], "<pre>"
  end

  SYMBOLS = {
    "a" => { "id" => "nt-1", "build" => "10.0.1.5", "pdb" => "ntkrnlmp.pdb", "label" => "",
             "types" => { "_TOKEN" => { "kind" => "struct", "size" => 16, "fields" => [
               { "off" => 0, "name" => "TokenSource", "type" => "struct _TOKEN_SOURCE", "depth" => 0 },
               { "off" => 8, "name" => "Flag", "type" => "unsigned long", "depth" => 0, "bits" => [3, 1] },
             ] }, "_KPCR" => { "kind" => "struct", "size" => 8, "fields" => [] } } },
    "b" => { "id" => "nt-0", "build" => "10.0.1.20", "pdb" => "ntkrnlmp.pdb", "types" => {} },
  }.freeze

  def test_symbol_profiles_newest_build_first_unless_a_default_is_named
    s = Glossary.symbol_profiles(SYMBOLS)
    assert_equal "nt-0", s["default"]
    assert_equal %w(nt-0 nt-1), s["profiles"].map { |p| p["id"] }
    assert_equal "nt-1", Glossary.symbol_profiles(SYMBOLS, "nt-1")["default"]
    assert_nil Glossary.symbol_profiles({})
  end

  def test_private_struct_gets_its_pdb_layout_from_the_profile
    k = term("_TOKEN", "struct")
    p = term("_KPCR", "struct")
    Glossary.attach_cdecl([k, p], CDECL, Glossary.symbol_profiles(SYMBOLS, "nt-1"))
    assert_includes k["cdecl"], "+0x000 TokenSource : struct _TOKEN_SOURCE"
    assert_includes k["cdecl"], "+0x008 Flag        : unsigned long  Pos 3, 1 Bit"
    assert_includes k["cdecl"], "10.0.1.5"
    assert_includes p["cdecl"], "dt nt!_KPCR"
  end

  def test_only_structs_and_known_names
    f = term("_IRP", "function")
    u = term("FOO", "struct")
    Glossary.attach_cdecl([f, u], CDECL)
    assert_nil f["cdecl"]
    assert_nil u["cdecl"]
  end
end
