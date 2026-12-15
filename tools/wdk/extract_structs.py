#!/usr/bin/env python3
"""Pull struct/union declarations out of the official WDK/SDK headers into _data/wdk_structs.json.

The kernel map shows a struct's C declaration (field types as the header declares them) next to the notes'
descriptions, and the tag name (`_IRP`) that WinDbg's public symbols use (`dt nt!_IRP`).
Nothing here is written by hand: every declaration is copied from a header. Structs that the headers only
declare as a pointer (`typedef struct _EPROCESS *PEPROCESS;`) are recorded as opaque, without a layout.

Headers: NuGet packages Microsoft.Windows.WDK.x64 and Microsoft.Windows.SDK.CPP (same build), e.g.
  unzip -j microsoft.windows.wdk.x64.10.0.26100.6584.nupkg 'c/Include/10.0.26100.0/km/wdm.h' \
        'c/Include/10.0.26100.0/km/ntddk.h' 'c/Include/10.0.26100.0/km/ntifs.h' -d hdr
  (also fltKernel.h ndis.h nbl.h from km/, objectheader.h from shared/, wdf*.h from Include/wdf/kmdf/1.35/)
  unzip -j microsoft.windows.sdk.cpp.10.0.26100.6584.nupkg 'c/Include/10.0.26100.0/shared/ntdef.h' -d hdr

Usage: python3 -I tools/wdk/extract_structs.py <hdr dir> <names.txt> <out.json> <version label>
  names.txt: one struct name per line (the map's struct notes); only those are kept.
"""
import json
import re
import sys

# first definition wins, in this order (km: wdm/ntddk/ntifs/fltKernel/ndis/nbl; shared: ntdef/guiddef; kmdf 1.35: wdf*)
HEADERS = ["wdm.h", "ntddk.h", "ntifs.h", "ntdef.h", "guiddef.h", "fltKernel.h", "ndis.h", "nbl.h", "objectheader.h",
           "wdfdriver.h", "wdfio.h", "wdfobject.h"]

# Kernel structures no public header declares. Only their type names are recorded — as Microsoft's public symbols
# for ntoskrnl name them, so `dt nt!<name>` in WinDbg shows the layout of the build being debugged. No fields, no
# offsets: those differ between builds and are not ours to write down.
PRIVATE = {
    "_TOKEN": "_TOKEN", "_OBJECT_HEADER": "_OBJECT_HEADER", "_HANDLE_TABLE": "_HANDLE_TABLE",
    "_POOL_HEADER": "_POOL_HEADER", "CM_KEY_BODY": "_CM_KEY_BODY", "CM_KEY_CONTROL_BLOCK": "_CM_KEY_CONTROL_BLOCK",
    "CM_KEY_NODE": "_CM_KEY_NODE", "CM_KEY_SECURITY": "_CM_KEY_SECURITY", "CM_KEY_VALUE": "_CM_KEY_VALUE",
    "HHIVE": "_HHIVE", "OPEN_PACKET": "_OPEN_PACKET", "VAD": "_MMVAD", "PTE": "_MMPTE",
    "PFN 데이터베이스": "_MMPFN", "TEB": "_TEB",
}


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


SAL_CALL = re.compile(r"\b(_[A-Z][A-Za-z0-9]*_|__drv_[A-Za-z0-9_]+|_When_|_At_|_Struct_size_bytes_|_Field_[A-Za-z0-9_]+)\s*\(")
SAL_WORD = re.compile(r"\b(_[A-Z][A-Za-z0-9]*_|__drv_[A-Za-z0-9_]+|__volatile|_Interlocked_operand_)\b(?!\s*\()[ \t]*")


def strip_sal(text):
    """drop SAL annotations (_Field_size_bytes_(n), __drv_aliasesMem, _Inout_ …): they are not part of the type"""
    out, i = [], 0
    while True:
        m = SAL_CALL.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        depth, j = 1, m.end()
        while j < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        while j < len(text) and text[j] in " \t":
            j += 1
        i = j
    text = "".join(out)
    text = SAL_WORD.sub("", text)
    return text


def match_brace(text, i):
    """index just past the '}' that closes the '{' at text[i]"""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if not depth:
                return j + 1
    return -1


HEAD = re.compile(r"^[ \t]*(?:typedef\s+)?(struct|union)\s+((?:DECLSPEC_\w+\s*(?:\([^)]*\))?\s*)*)(_\w+)\s*\{", re.M)
OPAQUE = re.compile(r"typedef\s+struct\s+(_\w+)\s*\*\s*(P\w+)")
ALIAS = r"^[ \t]*(#define[ \t]+{n}[ \t]+[\w ]+|typedef[ \t]+[\w ]+[ \t]+\*?{n};)[ \t]*$"


def tidy(body):
    lines = [ln.rstrip() for ln in body.split("\n")]
    out, blank = [], False
    for ln in lines:
        if not ln.strip():   # comments are gone, so blank lines only spread the declaration out
            continue
        blank = False
        ln = ln.replace("\t", "    ")
        ind = len(ln) - len(ln.lstrip())
        out.append(ln[:ind] + re.sub(r" {2,}", " ", ln.strip()).replace(" ;", ";"))
    while out and not out[-1].strip():
        out.pop()
    # dedent to the smallest indent (headers indent by 4)
    ind = min((len(l) - len(l.lstrip()) for l in out if l.strip() and not l.lstrip().startswith("#")), default=0)
    return "\n".join(l[ind:] if len(l) >= ind and not l[:ind].strip() else l.lstrip() for l in out)


ANON = re.compile(r"^(DUMMY(UNION|STRUCT)NAME\d*)?$")   # the headers spell anonymous members DUMMYUNIONNAME; "u" is a real name


def parse_members(body):
    """members of a struct body: [{name, decl, kids}] — nested anonymous unions/structs are flattened like PDB types"""
    body = "\n".join(l for l in body.split("\n") if not l.strip().startswith("#"))
    members, i, n = [], 0, len(body)
    while i < n:
        semi, brace = body.find(";", i), body.find("{", i)
        if semi < 0:
            break
        if 0 <= brace < semi:
            head = body[i:brace].strip()
            end = match_brace(body, brace)
            semi2 = body.find(";", end)
            tail = body[end:semi2].strip()
            kind = "union" if re.search(r"\bunion\b", head) else "struct"
            kids = parse_members(body[brace + 1:end - 1])
            names = [t.strip() for t in tail.split(",")] if tail else [""]
            for nm in names:
                if ANON.match(nm):
                    members.extend(kids)     # anonymous: its fields belong to the parent (as in the PDB)
                else:
                    members.append({"name": re.sub(r"\[.*", "", nm).strip("* "), "decl": kind + " { … } " + nm + ";", "kids": kids})
            i = semi2 + 1
            continue
        stmt = " ".join(body[i:semi].split())
        i = semi + 1
        if not stmt:
            continue
        m = re.match(r"^(.*?)([A-Za-z_]\w*)\s*((?:\[[^\]]*\])*)\s*(:\s*\w+)?$", stmt.split(",")[0])
        if not m:
            continue
        base = m.group(1).strip()
        decls = [stmt.split(",")[0]] + [base + " " + d.strip() for d in stmt.split(",")[1:]]
        for d in decls:
            mm = re.match(r"^(.*?)([A-Za-z_]\w*)\s*((?:\[[^\]]*\])*)\s*(:\s*\w+)?$", d)
            if mm:
                members.append({"name": mm.group(2), "decl": " ".join(d.split()) + ";", "kids": []})
    return members


def flat(members, prefix=""):
    out = []
    for m in members:
        path = prefix + m["name"]
        out.append({"path": path, "decl": m["decl"]})
        out.extend(flat(m["kids"], path + "."))
    return out


def main():
    hdr_dir, names_path, out_path, version = sys.argv[1:5]
    wanted = [l.strip() for l in open(names_path, encoding="utf-8") if l.strip()]
    defs, opaque, texts = {}, {}, {}
    for h in HEADERS:
        try:
            raw = open(hdr_dir + "/" + h, encoding="utf-8", errors="replace").read()
        except FileNotFoundError:
            continue
        text = strip_sal(strip_comments(raw))
        texts[h] = text
        for m in HEAD.finditer(text):
            tag = m.group(3)
            end = match_brace(text, m.end() - 1)
            semi = text.find(";", end)
            names = [t.strip() for t in text[end:semi].split(",") if t.strip()]
            tdef = [t for t in names if t and not t.startswith("*")]
            key = tag
            if key in defs:
                continue
            body = text[m.end():end - 1]
            clean = body
            decl = "typedef " + m.group(1) + " " + (m.group(2).strip() + " " if m.group(2).strip() else "") + tag + " {\n" + \
                "\n".join("    " + l if l.strip() else "" for l in tidy(clean).split("\n")) + "\n}" + (" " + ", ".join(names) if names else "") + ";"
            if not text[m.start():m.end()].lstrip().startswith("typedef"):
                decl = decl[len("typedef "):]
            defs[key] = {"tag": tag, "kind": m.group(1), "typedefs": tdef, "header": h,
                         "decl": decl, "fields": flat(parse_members(clean))}
        for m in OPAQUE.finditer(text):
            rec = opaque.setdefault(m.group(1), {"tag": m.group(1), "header": h})
            if m.group(2) == "P" + m.group(1)[1:]:   # only the matching pointer name (headers also alias PETHREAD → _KTHREAD)
                rec["pointer"] = m.group(2)
    by_name = {}
    for d in defs.values():
        by_name.setdefault(d["tag"], d)
        for t in d["typedefs"]:
            by_name.setdefault(t, d)
    out = {"version": version, "structs": {}, "opaque": {}, "private": {}}
    for w in wanted:
        if w in PRIVATE:
            out["private"][w] = {"tag": PRIVATE[w]}
            continue
        key = w if w in by_name else ("_" + w if "_" + w in by_name else None)
        if key:
            out["structs"][w] = by_name[key]
            continue
        tag = w if w.startswith("_") else "_" + w
        if tag in opaque and tag not in defs:
            out["opaque"][w] = opaque[tag]
            continue
        if re.match(r"^\w+$", w):   # not a struct in the headers: a macro or plain typedef (EX_PUSH_LOCK → ULONG_PTR)
            for h in HEADERS:
                m = re.search(ALIAS.format(n=re.escape(w)), texts.get(h, ""), re.M)
                if m:
                    out.setdefault("aliases", {})[w] = {"decl": " ".join(m.group(1).split()), "header": h}
                    break
    json.dump(out, open(out_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
    print("structs", len(out["structs"]), "opaque", len(out["opaque"]), "private", len(out["private"]),
          "aliases", len(out.get("aliases", {})), "of", len(wanted))


if __name__ == "__main__":
    main()
