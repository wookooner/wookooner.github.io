/*
 * Kernel map (/kernel-map/view/): turns assets/kernel-map/data.json (glossary notes + _data/kernel_map.yml)
 * and the user's own additions into graph nodes, edges, memory regions and scenarios.
 * Pure functions only; the page script draws them. Unit tests: node --test tools/test/
 */
(function (root) {
  "use strict";

  var DTYPES = {
    module: { label: "모듈·드라이버", color: "#4f8cff", r: 15 },
    component: { label: "커널 구성요소", color: "#39c5cf", r: 13 },
    "function": { label: "함수", color: "#3fb950", r: 8 },
    struct: { label: "구조체", color: "#e3b341", r: 9 },
    field: { label: "필드", color: "#a88a2c", r: 5 },
    registry: { label: "레지스트리", color: "#a371f7", r: 9 },
    data: { label: "타입·상수·변수", color: "#d18b47", r: 6 },
    concept: { label: "개념", color: "#8b949e", r: 7 },
    mitigation: { label: "보호 기법", color: "#f85149", r: 7 },
    bugclass: { label: "취약점·익스플로잇", color: "#f778ba", r: 7 },
  };

  var KIND_TO_DTYPE = {
    file: "module", tool: "module", component: "component", framework: "component",
    "function": "function", struct: "struct", field: "field", type: "data", constant: "data",
    variable: "data", setting: "registry", concept: "concept", mitigation: "mitigation",
    bugclass: "bugclass", unknown: "concept",
  };

  var DTYPE_TO_KIND = {
    module: "file", component: "component", "function": "function", struct: "struct", field: "field",
    registry: "setting", data: "variable", concept: "concept", mitigation: "mitigation", bugclass: "bugclass",
  };

  var RINGS = ["user", "boundary", "exec", "kernel"];

  // Not declarations: these dtypes get a box of their own kind instead of a header.
  var NON_DECL = { concept: "concept", mitigation: "mitigation", bugclass: "bugclass" };
  var BUBBLE_DTYPES = { module: true, component: true };
  var MEMORY_ROLES = {
    storage: "저장", points: "가리킴", describes: "기술", allocates: "할당",
    maps: "매핑", unmaps: "매핑 해제", locks: "잠금", unlocks: "잠금 해제",
    releases: "해제", related: "관련", image: "이미지",
  };
  var DEFAULT_TIERS = {
    wdk: { label: "WDK 공개 헤더", color: "#3fb950" },
    sdk: { label: "Windows SDK 공개", color: "#58a6ff" },
    native: { label: "Native API · 부분 공개", color: "#39c5cf" },
    "private": { label: "비공개 · 문서화 안 됨", color: "#ff7b72" },
    sample: { label: "샘플 코드", color: "#b392f0" },
    cpu: { label: "CPU 아키텍처", color: "#d18b47" },
    registry: { label: "레지스트리 경로·값", color: "#a371f7" },
    concept: { label: "개념 (선언 없음)", color: "#8b949e" },
    unknown: { label: "출처 미기재", color: "#6e7681" },
  };

  /** "[[Name|label]]" / "Name#heading" / " Name " → "name" */
  function norm(value) {
    var s = String(value == null ? "" : value).trim();
    var m = s.match(/^\[\[([\s\S]*)\]\]$/);
    if (m) s = m[1];
    return s.split("|")[0].split("#")[0].trim().toLowerCase();
  }

  function slug(text) {
    var s = String(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    if (s) return s;
    var h = 0;
    for (var i = 0; i < String(text).length; i++) h = (h * 31 + String(text).charCodeAt(i)) >>> 0;
    return "n" + h.toString(16);
  }

  function list(value) {
    if (value == null || value === "") return [];
    return (Array.isArray(value) ? value : [value]).map(function (v) { return String(v).trim(); })
      .filter(Boolean);
  }

  function uniq(arr) {
    var seen = {};
    return arr.filter(function (x) { if (seen[x]) return false; seen[x] = true; return true; });
  }

  /** "포함 → [[IO_STACK_LOCATION]]" → { label: "포함", target: "IO_STACK_LOCATION" } */
  function parseEdge(text) {
    var m = String(text).match(/\[\[([^\]]+)\]\]/);
    if (!m) return null;
    var label = String(text).replace(m[0], " ").replace(/(→|->|=>)/g, " ").replace(/\s+/g, " ").trim();
    return { target: m[1].split("|")[0].trim(), label: label || "관련" };
  }

  /** Name lookup: file name / title first, aliases after (like the glossary's own index). */
  function Lookup() {
    this.primary = {};
    this.alias = {};
  }
  Lookup.prototype.add = function (node) {
    var self = this;
    [node.name, node.title].forEach(function (k) {
      k = norm(k);
      if (k && !self.primary[k]) self.primary[k] = node.id;
    });
    (node.aliases || []).forEach(function (a) {
      a = norm(a);
      if (a && !self.alias[a]) self.alias[a] = node.id;
    });
  };
  Lookup.prototype.resolve = function (ref) {
    var k = norm(ref);
    if (!k) return null;
    return this.primary[k] || this.alias[k] || null;
  };

  function folderOf(term) {
    var p = term.path || [];
    return p.length ? p[p.length - 1] : "";
  }

  function dtypeOfTerm(term) {
    var folder = folderOf(term);
    if (folder === "설정값·레지스트리" && (term.kind === "concept" || term.kind === "constant")) return "registry";
    if (folder === "익스플로잇·분석 용어") return "bugclass";
    return KIND_TO_DTYPE[term.kind] || "concept";
  }

  function regexOrNull(src) {
    try { return src ? new RegExp(src) : null; } catch (e) { return null; }
  }

  /**
   * data: { terms, overlay, kinds, glossary_url }  (assets/kernel-map/data.json)
   * additions: { nodes: [{name, type, ring, cluster, memory, summary}], edges: [[from, to, label]] }
   */
  function buildModel(data, additions) {
    data = data || {};
    var overlay = data.overlay || {};
    var rules = overlay.rules || {};
    additions = additions || {};
    var nodes = [];
    var byId = {};
    var lookup = new Lookup();
    var warnings = [];

    function addNode(n) {
      var id = n.id, i = 2;
      while (byId[id]) id = n.id + "-" + i++;
      n.id = id;
      nodes.push(n);
      byId[id] = n;
      return n;
    }

    // 1. glossary notes
    (data.terms || []).forEach(function (t) {
      addNode({
        id: t.id, name: t.name || t.title, title: t.title, ko: t.ko || "", kind: t.kind,
        kindLabel: t.kind_label || "", path: t.path || [], summary: t.summary || "",
        definedIn: t.defined_in || "", aliases: t.aliases || [], status: t.status || "draft",
        url: t.url || "", html: t.html || "", links: t.links || [], map: t.map || {},
        source: "glossary", dtype: dtypeOfTerm(t),
        set: {}, // explicit settings: ring, cluster, memory, dtype
      });
    });
    nodes.forEach(function (n) { lookup.add(n); });

    // 2. overlay nodes, then 3. the user's additions: new map-only nodes or placement overrides
    function applyNodeSpec(spec, source) {
      if (!spec || !spec.name) return;
      var id = lookup.primary[norm(spec.name)] || lookup.primary[norm(spec.title)];
      var n = id ? byId[id] : null;
      if (!n) {
        n = addNode({
          id: (source === "user" ? "user:" : "map:") + slug(spec.name), name: spec.name,
          title: spec.title || spec.name, ko: spec.ko || "", kind: DTYPE_TO_KIND[spec.type] || "concept",
          kindLabel: "", path: [], summary: spec.summary || "", definedIn: spec.defined_in || "",
          aliases: list(spec.aliases), status: "draft", url: "", html: spec.html || "", links: [], map: {},
          source: source, dtype: DTYPES[spec.type] ? spec.type : "concept", set: {},
        });
        lookup.add(n);
      } else if (source === "user" && spec.summary && !n.summary) {
        n.summary = spec.summary;
      }
      if (spec.ring) n.set.ring = spec.ring;
      if (spec.cluster) n.set.cluster = spec.cluster;
      if (spec.memory) n.set.memory = list(spec.memory);
      if (spec.decl) n.set.decl = String(spec.decl);
      if (spec.type && DTYPES[spec.type] && n.source !== "glossary") n.dtype = spec.type;
      if (source === "user") n.userEdited = true;
    }
    (overlay.nodes || []).forEach(function (s) { applyNodeSpec(s, "overlay"); });
    (additions.nodes || []).forEach(function (s) { applyNodeSpec(s, "user"); });

    // a note's own front matter wins over the overlay
    nodes.forEach(function (n) {
      var m = n.map || {};
      if (m.ring) n.set.ring = m.ring;
      if (m.module) n.set.cluster = m.module;
      if (m.memory) n.set.memory = list(m.memory);
      if (m.decl) n.set.decl = m.decl;
    });

    // 4. anchors and groups
    var groups = {};
    var anchors = [];
    (overlay.anchors || []).forEach(function (a) {
      var ring = RINGS.indexOf(a.ring) >= 0 ? a.ring : "kernel";
      if (a.group) {
        groups[a.group] = { id: a.group, label: a.label || a.group, ring: ring, x: +a.x, y: +a.y };
        anchors.push({ group: a.group, ring: ring, x: +a.x, y: a.y == null ? 0.5 : +a.y });
        return;
      }
      var id = lookup.resolve(a.ref);
      if (!id) { warnings.push("anchor: '" + a.ref + "' 노드 없음"); return; }
      byId[id].anchor = { ring: ring, x: +a.x, y: a.y == null ? 0.5 : +a.y };
      anchors.push({ node: id, ring: ring, x: +a.x, y: a.y == null ? 0.5 : +a.y });
    });

    function resolveCluster(ref) {
      if (!ref) return null;
      var s = String(ref).trim();
      if (/^grp:/.test(s)) return groups[s] ? s : null;
      return lookup.resolve(s);
    }

    // 5. field → parent struct ("IRP.AssociatedIrp.MasterIrp" → IRP);
    //    enum value → its enum ("TOKEN_TYPE.TokenPrimary" → TOKEN_TYPE), so it sits under the enum and in its row
    nodes.forEach(function (n) {
      var isEnumVal = n.dtype === "data" && /^[A-Za-z_]\w*\.[A-Za-z_]\w*$/.test(n.title);
      if (n.dtype !== "field" && !isEnumVal) return;
      var parts = String(n.title).split(".");
      for (var k = parts.length - 1; k >= 1; k--) {
        var pid = lookup.resolve(parts.slice(0, k).join("."));
        if (pid && pid !== n.id && (!isEnumVal || (byId[pid] && (byId[pid].dtype === "data" || byId[pid].dtype === "struct")))) { n.parent = pid; break; }
      }
      if (isEnumVal) return;
      // "IRP의 필드 (…)" / "IO_STACK_LOCATION.Parameters.DeviceIoControl의 필드"
      var m = !n.parent && String(n.definedIn || "").match(/^\s*([A-Za-z_][\w.]*)\s*의 필드/);
      if (m) {
        var ps = m[1].split(".");
        for (var j = ps.length; j >= 1; j--) {
          var qid = lookup.resolve(ps.slice(0, j).join("."));
          if (qid && qid !== n.id) { n.parent = qid; break; }
        }
      }
    });

    // 6. cluster
    var prefixRules = (rules.prefix || []).map(function (r) { return { re: regexOrNull(r.pattern), cluster: r.cluster }; });
    var definedRules = (rules.defined_in || []).map(function (r) { return { re: regexOrNull(r.pattern), cluster: r.cluster }; });
    var typeKinds = list(rules.type_kinds);
    function ruleCluster(n) {
      if (n.set.cluster) return resolveCluster(n.set.cluster);
      if (typeKinds.indexOf(n.kind) >= 0 && groups["grp:types"]) return "grp:types";
      var i, c;
      for (i = 0; i < prefixRules.length; i++) {
        if (prefixRules[i].re && (prefixRules[i].re.test(n.name) || prefixRules[i].re.test(n.title))) {
          c = resolveCluster(prefixRules[i].cluster);
          if (c) return c;
        }
      }
      for (i = 0; i < definedRules.length; i++) {
        if (definedRules[i].re && n.definedIn && definedRules[i].re.test(n.definedIn)) {
          c = resolveCluster(definedRules[i].cluster);
          if (c) return c;
        }
      }
      if (rules.kinds && rules.kinds[n.kind]) {
        c = resolveCluster(rules.kinds[n.kind]);
        if (c) return c;
      }
      var folder = folderOf(n);
      if (rules.folders && folder && rules.folders[folder]) return resolveCluster(rules.folders[folder]);
      return null;
    }
    nodes.forEach(function (n) {
      var c = n.anchor ? null : ruleCluster(n);
      n.cluster = c === n.id ? null : c;
    });
    nodes.forEach(function (n) {
      if (n.parent && !n.set.cluster && byId[n.parent]) n.cluster = byId[n.parent].cluster || n.parent;
    });

    // 7. ring
    var userDefined = regexOrNull(rules.user_defined_in);
    var userKinds = list(rules.user_kinds);
    var userNames = list(rules.user_names).map(norm);
    function clusterRing(c) {
      if (!c) return null;
      if (groups[c]) return groups[c].ring;
      var cn = byId[c];
      return cn && cn.anchor ? cn.anchor.ring : null;
    }
    nodes.forEach(function (n) {
      var r = RINGS.indexOf(n.set.ring) >= 0 ? n.set.ring : null;
      if (!r && n.anchor) r = n.anchor.ring;
      if (!r && (userNames.indexOf(norm(n.name)) >= 0 || userNames.indexOf(norm(n.title)) >= 0)) r = "user";
      if (!r && userKinds.indexOf(n.kind) >= 0 && n.source === "glossary") r = "user";
      if (!r && userDefined && n.definedIn && userDefined.test(n.definedIn)) r = "user";
      if (!r && n.parent && byId[n.parent]) r = null; // decided after parents
      if (!r) r = clusterRing(n.cluster) === "user" ? "user" : null;
      n.ring = r;
    });
    nodes.forEach(function (n) {
      if (!n.ring) n.ring = (n.parent && byId[n.parent] && byId[n.parent].ring) || "kernel";
      if (n.ring === "boundary" && !n.anchor) n.ring = "kernel";
    });

    // 8. memory regions
    var regions = (overlay.regions || []).map(function (r) {
      return {
        id: r.id, name: r.name || r.id, tag: r.tag || "", range: r.range || "", note: r.note || "",
        color: r.color || "#8b949e", primary: !!r.primary,
        slots: (r.slots || []).map(function (s) {
          var refs = list(s.refs);
          var ids = [];
          refs.forEach(function (ref) {
            var id = lookup.resolve(ref);
            if (id) ids.push(id); else warnings.push("slot: '" + ref + "' 노드 없음");
          });
          return { label: s.label, nodes: uniq(ids) };
        }),
      };
    });
    var regionIndex = {};
    regions.forEach(function (r) {
      [r.id, r.name, r.tag].forEach(function (k) { if (k) regionIndex[String(k).toLowerCase()] = r.id; });
    });
    // A slot is an association, not proof that the node itself resides there.
    nodes.forEach(function (n) { n.regions = []; n.memoryFacts = []; });
    nodes.forEach(function (n) {
      (n.set.memory || []).forEach(function (m) {
        var rid = regionIndex[String(m).toLowerCase()];
        if (rid) n.regions.push(rid); else warnings.push(n.title + ": 메모리 영역 '" + m + "' 없음");
      });
    });
    regions.forEach(function (r) {
      r.slots.forEach(function (s) { s.nodes.forEach(function (id) { byId[id].regions.push(r.id); }); });
    });
    (overlay.memory_relations || []).forEach(function (spec) {
      var n = byId[lookup.resolve(spec.node)], rid = spec.region || null;
      var target = spec.to && byId[lookup.resolve(spec.to)];
      if (!n || !Object.prototype.hasOwnProperty.call(MEMORY_ROLES, spec.role) ||
          (rid && regionIndex[rid] !== rid) || (spec.to && !target) ||
          (!target && !spec.target) || !spec.source || !spec.when ||
          (spec.role === "storage" && !rid)) {
        warnings.push("memory_relations: 잘못된 관계 " + spec.node + " / " + spec.role);
        return;
      }
      n.memoryFacts.push({ role: spec.role, region: rid, target: spec.target || target.title,
        targetId: target ? target.id : null, condition: spec.when, source: spec.source });
      if (rid) n.regions.push(rid);
    });
    nodes.forEach(function (n) {
      if (n.dtype === "module" && /\.(sys|exe)$/i.test(n.name) && n.ring !== "user" && regionIndex.images) {
        n.regions.push("images");
      }
      if (n.dtype === "module" && /\.dll$/i.test(n.name) && n.ring === "user" && regionIndex.user) {
        n.regions.push("user");
      }
      n.directRegions = uniq(n.regions);
      n.directRegions.forEach(function (rid) {
        if (n.memoryFacts.some(function (f) { return f.region === rid; })) return;
        var image = n.dtype === "module" && (rid === "images" || rid === "user");
        n.memoryFacts.push({ role: image ? "image" : "related", region: rid, target: n.title });
      });
    });
    // A field is part of its container, even if its value points elsewhere.
    // Only propagate documented storage. Do not inherit pointees or legacy tags.
    nodes.forEach(function (n) {
      var p = n, seen = new Set();
      while (p.dtype === "field" && byId[p.parent] && !seen.has(p.id) &&
             !n.memoryFacts.some(function (f) { return f.role === "storage"; })) {
        seen.add(p.id);
        p = byId[p.parent];
        p.memoryFacts.forEach(function (f) {
          if (f.role === "storage" && !f.inheritedFrom) {
            n.memoryFacts.unshift(Object.assign({}, f, { inheritedFrom: p.id }));
          }
        });
      }
      n.regions = uniq(n.memoryFacts.map(function (f) { return f.region; }).filter(Boolean));
    });
    regions.forEach(function (r) {
      r.nodeIds = nodes.filter(function (n) { return n.regions.indexOf(r.id) >= 0; }).map(function (n) { return n.id; });
      r.inheritedCount = r.nodeIds.filter(function (id) { return byId[id].directRegions.indexOf(r.id) < 0; }).length;
    });

    // 9. edges
    var edges = [];
    var pairs = {}, flowKeys = {};
    function pairKey(a, b) { return a < b ? a + "|" + b : b + "|" + a; }
    function addEdge(from, to, label, type, source) {
      if (!from || !to || from === to) return;
      var key = from + ">" + to;
      if (type !== "link" && type !== "member") {
        if (flowKeys[key]) return flowKeys[key];
      }
      if ((type === "link" || type === "member") && pairs[pairKey(from, to)]) return;
      pairs[pairKey(from, to)] = true;
      var e = { key: key, source: from, target: to, label: label || "", type: type, origin: source };
      if (type === "flow") {
        flowKeys[key] = e;
        e.statements = [];
        e.refs = [];
      }
      edges.push(e);
      return e;
    }
    function flowFrom(spec, source, fromId) {
      var f = fromId || lookup.resolve(spec[0]), t = lookup.resolve(spec[1]);
      if (!f || !t) {
        warnings.push("edge: " + spec[0] + " → " + spec[1] + " (" + (!f ? spec[0] : spec[1]) + " 노드 없음)");
        return;
      }
      // One path per pair, with the exact claim and provenance of each input.
      if (byId[f].dtype === "struct" && byId[t].dtype === "field") {
        var owner = byId[t], visited = new Set();
        while (owner && owner.dtype === "field" && !visited.has(owner.id)) {
          visited.add(owner.id);
          owner = byId[owner.parent];
        }
        if (owner && owner.dtype === "struct" && owner.id !== f) {
          warnings.push("edge: 필드 소유자 확인 " + spec[0] + " → " + spec[1] + " (" + owner.title + ")");
        }
      }
      var e = addEdge(f, t, spec[2] || "관련", "flow", source);
      if (!e) return;
      var ref = spec[3] ? String(spec[3]) : "";
      e.statements.push({ label: spec[2] || "관련", origin: source, ref: ref });
      if (ref && e.refs.indexOf(ref) < 0) e.refs.push(ref);
      if (ref && !e.ref) e.ref = ref;
    }
    (overlay.edges || []).forEach(function (e) { flowFrom(e, "overlay"); });
    nodes.forEach(function (n) {
      list((n.map || {}).edges).forEach(function (s) {
        var pe = parseEdge(s);
        if (pe) flowFrom([n.title, pe.target, pe.label], "note", n.id);
      });
    });
    (additions.edges || []).forEach(function (e) { flowFrom(e, "user"); });
    nodes.forEach(function (n) { if (n.parent) addEdge(n.parent, n.id, "멤버", "member", "auto"); });
    nodes.forEach(function (n) {
      n.links.forEach(function (to) { if (byId[to]) addEdge(n.id, to, "링크", "link", "note"); });
    });

    // 10. declaration source → header-style boxes (source × cluster × ring)
    var decl = overlay.declarations || {};
    var tiers = {};
    Object.keys(DEFAULT_TIERS).forEach(function (k) { tiers[k] = DEFAULT_TIERS[k]; });
    Object.keys(decl.tiers || {}).forEach(function (k) { tiers[k] = decl.tiers[k]; });
    var sources = {};
    function addSource(id, label, tier, short) {
      if (!sources[id]) sources[id] = { id: id, label: label || id, short: short || label || id, tier: tiers[tier] ? tier : "unknown" };
      return id;
    }
    (decl.sources || []).forEach(function (sc) { addSource(sc.id, sc.label, sc.tier, sc.short); });
    addSource("concept", "개념", "concept");
    addSource("mitigation", "보호 기법", "concept");
    addSource("bugclass", "취약점·익스플로잇", "concept");
    addSource("registry", "레지스트리 경로·값", "registry");
    addSource("unknown", "출처 미기재", "unknown");
    var declRules = (decl.rules || []).map(function (r) {
      return { field: r.name ? "name" : "defined_in", re: regexOrNull(r.name || r.defined_in), source: r.source };
    });
    var sdkHeaders = list(decl.sdk_headers).map(function (h) { return h.toLowerCase(); });
    function sourceOf(n) {
      if (n.set.decl) {
        var sid = n.set.decl.trim();
        if (sources[sid]) return sid;
        if (/\.h$/i.test(sid)) return addSource("h:" + sid.toLowerCase(), sid, sdkHeaders.indexOf(sid.toLowerCase()) >= 0 ? "sdk" : "wdk");
        warnings.push(n.title + ": 선언 출처 '" + sid + "' 없음");
      }
      if (NON_DECL[n.dtype]) return NON_DECL[n.dtype];
      for (var i = 0; i < declRules.length; i++) {
        var r = declRules[i];
        var text = r.field === "name" ? n.title : n.definedIn;
        if (r.re && text && r.re.test(text) && sources[r.source]) return r.source;
      }
      var h = String(n.definedIn || "").match(/\b([A-Za-z0-9_]+\.h)\b/);
      if (h) {
        var name = h[1];
        return addSource("h:" + name.toLowerCase(), name, sdkHeaders.indexOf(name.toLowerCase()) >= 0 ? "sdk" : "wdk");
      }
      if (n.dtype === "registry") return "registry";
      if (n.dtype === "concept") return "concept";
      return "unknown";
    }
    var boxes = {};
    nodes.forEach(function (n) {
      n.decl = null; n.box = null;
      if (n.anchor || BUBBLE_DTYPES[n.dtype]) return;
      if (n.parent && byId[n.parent] && !n.set.decl) return; // fields: decided by their struct below
      n.decl = sourceOf(n);
    });
    nodes.forEach(function (n) {
      if (n.anchor || BUBBLE_DTYPES[n.dtype] || n.decl) return;
      var p = byId[n.parent];
      n.decl = p && p.decl ? p.decl : sourceOf(n);
    });
    nodes.forEach(function (n) {
      if (!n.decl) return;
      var p = n.parent && byId[n.parent];
      var cluster = p && p.decl === n.decl ? p.cluster : n.cluster;
      var ring = p && p.decl === n.decl ? p.ring : n.ring;
      var key = n.decl + "|" + (cluster || "-") + "|" + ring;
      if (!boxes[key]) boxes[key] = { id: key, source: n.decl, tier: sources[n.decl].tier, cluster: cluster, ring: ring, members: [] };
      boxes[key].members.push(n.id);
      n.box = key;
    });

    // 10b. table: layers (system structure / stage rows) × columns (declaration tiers)
    var layers = (overlay.layers || []).map(function (l) {
      return { id: String(l.id), label: l.label || l.id, sub: l.sub || "", desc: l.desc || "", ring: RINGS.indexOf(l.ring) >= 0 ? l.ring : "kernel",
        isDefault: !!l["default"], clusters: [] };
    });
    if (!layers.length) {
      layers = [{ id: "user", label: "유저 모드", sub: "", ring: "user", isDefault: true, clusters: [] },
        { id: "boundary", label: "syscall 경계", sub: "", ring: "boundary", isDefault: true, clusters: [] },
        { id: "kernel", label: "커널 모드", sub: "", ring: "kernel", isDefault: true, clusters: [] }];
    }
    var clusterLayer = {};
    (overlay.layers || []).forEach(function (l, i) {
      list(l.clusters).forEach(function (ref) {
        var c = resolveCluster(ref);
        if (!c) { warnings.push("layers." + l.id + ": '" + ref + "' 없음"); return; }
        if (!clusterLayer[c]) { clusterLayer[c] = layers[i].id; layers[i].clusters.push(c); }
      });
    });
    var defaultLayer = {};
    layers.forEach(function (l) { if (l.isDefault && !defaultLayer[l.ring]) defaultLayer[l.ring] = l.id; });
    RINGS.forEach(function (r) { if (!defaultLayer[r]) defaultLayer[r] = (layers.filter(function (l) { return l.ring === r; })[0] || layers[layers.length - 1]).id; });
    function layerFrom(start, ring) {
      var seen = {}, id = start;
      for (var k = 0; id && k < 6 && !seen[id]; k++) {
        if (clusterLayer[id]) return clusterLayer[id];
        seen[id] = true;
        id = byId[id] ? byId[id].cluster : null;
      }
      return defaultLayer[ring] || defaultLayer.kernel;
    }
    nodes.forEach(function (n) {
      if (n.box) {
        var b = boxes[n.box];
        n.layer = layerFrom(b.cluster, b.ring);
      } else {
        n.layer = clusterLayer[n.id] || layerFrom(n.cluster, n.ring);
      }
    });
    var columns = (decl.columns || overlay.columns || [
      { id: "private", label: "비공개 · 내부", tiers: ["private"] },
      { id: "native", label: "Native API · 부분 공개", tiers: ["native"] },
      { id: "wdk", label: "WDK 공개", tiers: ["wdk"] },
      { id: "sdk", label: "SDK 공개", tiers: ["sdk"] },
      { id: "other", label: "기타", tiers: [] },
    ]).map(function (c) { return { id: String(c.id), label: c.label || c.id, tiers: list(c.tiers) }; });
    var tierCol = {};
    columns.forEach(function (c) { c.tiers.forEach(function (t) { if (!tierCol[t]) tierCol[t] = c.id; }); });
    nodes.forEach(function (n) {
      n.col = n.decl ? (tierCol[sources[n.decl].tier] || columns[columns.length - 1].id) : null;
    });

    // 11. scenarios
    var scenarios = (overlay.scenarios || []).map(function (s) {
      return {
        id: s.id, title: s.title, section: s.section || "",
        steps: (s.steps || []).map(function (st) {
          var ids = list(st.nodes).map(function (r) { return lookup.resolve(r); });
          list(st.nodes).forEach(function (r, i) { if (!ids[i]) warnings.push("scenario " + s.id + ": " + r + " 노드 없음"); });
          var resolved = ids.filter(Boolean), state = st.state || null;
          // An explicit [] means nothing is mapped/live here. Never refill it from static tags.
          var explicit = Array.isArray(st.regions) || !!st.regions;
          var active = explicit ? list(st.regions) : resolved.reduce(function (a, id) {
            return a.concat(byId[id].regions);
          }, []);
          active = uniq(active).filter(function (r) {
            if (regionIndex[r] === r) return true;
            warnings.push("scenario " + s.id + ": 영역 없음 " + r);
            return false;
          });
          if (state && (!explicit || !st.source || typeof state !== "object" || Array.isArray(state) ||
              !Object.keys(state).length || Object.keys(state).some(function (k) { return typeof state[k] !== "string" || !state[k]; }))) {
            warnings.push("scenario " + s.id + ": 수명 상태·영역·출처 확인");
          }
          return {
            nodes: resolved, regions: active, state: state, explicitRegions: explicit,
            text: st.text || "",
            source: st.source || "", quote: st.quote || "",
          };
        }),
      };
    });

    // 12. core view
    var core = {};
    // core: a flat list, or lists grouped by area ({ "I/O 관리자": [...], ... })
    var coreRefs = overlay.core && typeof overlay.core === "object" && !Array.isArray(overlay.core)
      ? Object.keys(overlay.core).reduce(function (a, k) { return a.concat(list(overlay.core[k])); }, []) : list(overlay.core);
    coreRefs.forEach(function (r) { var id = lookup.resolve(r); if (id) core[id] = true; else warnings.push("core: 노드 없음 " + r); });
    edges.forEach(function (e) {
      if (e.type === "flow" && (overlay.core_flows !== false || e.origin !== "overlay" ||
          e.statements.some(function (s) { return s.origin === "user"; }))) {
        core[e.source] = true; core[e.target] = true;
      }
    });
    regions.forEach(function (r) { r.slots.forEach(function (s) { s.nodes.forEach(function (id) { core[id] = true; }); }); });
    scenarios.forEach(function (s) { if (!s.section) s.steps.forEach(function (st) { st.nodes.forEach(function (id) { core[id] = true; }); }); });
    anchors.forEach(function (a) { if (a.node) core[a.node] = true; });
    nodes.forEach(function (n) { n.core = !!core[n.id] || n.source === "user" || !!n.userEdited; });

    // degree (for size)
    nodes.forEach(function (n) { n.degree = 0; });
    edges.forEach(function (e) { byId[e.source].degree++; byId[e.target].degree++; });

    return {
      nodes: nodes, byId: byId, edges: edges, regions: regions, groups: groups, anchors: anchors,
      scenarios: scenarios, warnings: warnings, lookup: lookup, glossaryUrl: data.glossary_url || "",
      boxes: boxes, sources: sources, tiers: tiers, layers: layers, columns: columns,
    };
  }

  /** Ranked search over title, aliases, Korean name, summary and defined_in. */
  function search(nodes, query, limit) {
    var q = String(query || "").trim().toLowerCase();
    if (!q) return [];
    var words = q.split(/\s+/);
    var compact = q.replace(/\s+/g, "");
    var out = [];
    nodes.forEach(function (n) {
      var title = String(n.title).toLowerCase();
      var aliases = (n.aliases || []).map(function (a) { return String(a).toLowerCase(); });
      var ko = String(n.ko || "").toLowerCase();
      var s = 0;
      if (title === q || String(n.name).toLowerCase() === q) s = 100;
      else if (aliases.indexOf(q) >= 0) s = 90;
      else if (title.indexOf(q) === 0) s = 80;
      else if (aliases.some(function (a) { return a.indexOf(q) === 0; })) s = 65;
      else if (title.indexOf(q) >= 0) s = 55;
      else if (aliases.some(function (a) { return a.indexOf(q) >= 0; })) s = 45;
      else if (ko && ko.indexOf(q) >= 0) s = 40;
      else {
        var hay = [title, aliases.join(" "), ko, n.summary, n.definedIn].join(" ").toLowerCase();
        if (words.every(function (w) { return hay.indexOf(w) >= 0; })) s = 10;
        else if (compact.length > 1 && hay.replace(/\s+/g, "").indexOf(compact) >= 0) s = 5; // "스핀잠금" → "스핀 잠금"
      }
      if (s) out.push({ node: n, score: s + (n.core ? 3 : 0) + Math.min(n.degree || 0, 20) / 10 });
    });
    out.sort(function (a, b) {
      return b.score - a.score || String(a.node.title).length - String(b.node.title).length ||
        String(a.node.title).localeCompare(String(b.node.title));
    });
    return out.slice(0, limit || 12).map(function (x) { return x.node; });
  }

  /** A glossary note (Obsidian template + map fields) for a node the user added in the viewer. */
  function noteMarkdown(node, outEdges, byId) {
    function q(s) { return JSON.stringify(String(s || "")); }
    var edgeLines = (outEdges || []).map(function (e) {
      return q(e.label + " [[" + (byId[e.target] ? byId[e.target].title : e.target) + "]]");
    });
    var cluster = node.cluster && byId[node.cluster] ? "[[" + byId[node.cluster].title + "]]" : "";
    return [
      "---",
      "title: " + q(node.title),
      "ko: ",
      "kind: " + (DTYPE_TO_KIND[node.dtype] || "concept"),
      "aliases: []",
      "summary: " + q(node.summary),
      "defined_in: " + (node.definedIn ? q(node.definedIn) : ""),
      "related: []",
      "status: draft",
      "ring: " + node.ring,
      "module: " + (cluster ? q(cluster) : ""),
      "memory: [" + (node.directRegions || node.regions || []).join(", ") + "]",
      "edges: [" + edgeLines.join(", ") + "]",
    ].concat(node.set && node.set.decl ? ["decl: " + node.set.decl] : []).concat([
      "---",
      "",
      "## 어떻게 쓰이나",
      "",
      "- ",
      "",
      "## 헷갈리는 점",
      "",
      "- ",
      "",
      "## 확인 방법",
      "",
      "- ",
      "",
    ]).join("\n");
  }

  var api = {
    DTYPES: DTYPES, KIND_TO_DTYPE: KIND_TO_DTYPE, DTYPE_TO_KIND: DTYPE_TO_KIND,
    NON_DECL: NON_DECL, BUBBLE_DTYPES: BUBBLE_DTYPES, MEMORY_ROLES: MEMORY_ROLES,
    norm: norm, slug: slug, parseEdge: parseEdge, buildModel: buildModel, search: search,
    noteMarkdown: noteMarkdown,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.KernelMapModel = api;
})(typeof window !== "undefined" ? window : this);
