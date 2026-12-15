#!/usr/bin/env python3
"""Pull private struct layouts out of a Microsoft public PDB into a symbol profile (_data/symbols/<id>.json).

The WDK headers do not declare structs such as _EPROCESS, _TOKEN or _OBJECT_HEADER. Microsoft's public
symbols for the kernel (ntkrnlmp.pdb on msdl.microsoft.com) do carry their type records, which is what
WinDbg's `dt nt!_EPROCESS` prints. This script reads those records; nothing is written by hand.
A layout belongs to one build: offsets move between builds, so every profile names its build and PDB.

1. Pick a build, e.g. from winbindex's data (github.com/m417z/winbindex, gh-pages branch,
   data/by_filename_compressed/ntoskrnl.exe.json.gz): fileInfo.timestamp and fileInfo.virtualSize.
2. Download the binary and read its CodeView record (RSDS: PDB name, GUID, age):
     https://msdl.microsoft.com/download/symbols/ntoskrnl.exe/<TIMESTAMP %08X><VIRTUALSIZE %x>/ntoskrnl.exe
3. Download the PDB:  https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/<GUID><AGE %X>/ntkrnlmp.pdb
4. llvm-pdbutil dump -types ntkrnlmp.pdb > types.txt
5. python3 -I tools/pdb/extract_pdb_types.py types.txt names.txt out.json \
       --id ntkrnlmp-26100.10248 --module ntoskrnl.exe --build 10.0.26100.10248 \
       --pdb ntkrnlmp.pdb --guid <GUID> --age <AGE> --label "Windows 11 24H2 (KB…)"
   names.txt: one struct tag per line (`_EPROCESS`); only those (and the anonymous types nested in them)
   are written.
"""
import argparse
import json
import re
import sys

REC = re.compile(r"^\s*0x([0-9A-F]+) \| (LF_\w+) \[size = \d+\](?: `(.*)`)?$")
MEMBER = re.compile(r"- LF_MEMBER \[name = `([^`]*)`, Type = 0x([0-9A-F]+)(?: \(([^)]*)\))?, offset = (\d+), attrs = \w+\]")
ENUMERATE = re.compile(r"- LF_ENUMERATE \[(\w+) = (-?\d+)\]")
SIMPLE = re.compile(r"0x([0-9A-F]+) \(([^)]*)\)")

SIMPLE_SIZE = {
    "void": 0, "char": 1, "signed char": 1, "unsigned char": 1, "bool": 1, "char8_t": 1,
    "short": 2, "unsigned short": 2, "wchar_t": 2, "char16_t": 2,
    "long": 4, "unsigned long": 4, "int": 4, "unsigned": 4, "float": 4, "HRESULT": 4, "char32_t": 4,
    "__int64": 8, "unsigned __int64": 8, "double": 8, "__int128": 16, "unsigned __int128": 16,
}


def parse(path):
    recs = {}
    cur = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = REC.match(line)
            if m:
                cur = {"kind": m.group(2), "name": m.group(3), "lines": []}
                recs[int(m.group(1), 16)] = cur
            elif cur is not None:
                cur["lines"].append(line.strip())
    for r in recs.values():
        body = " ".join(r["lines"])
        k = r["kind"]
        if k in ("LF_STRUCTURE", "LF_UNION", "LF_CLASS"):
            fl = re.search(r"field list: (?:0x([0-9A-F]+)|<no type>)", body)
            r["fields"] = int(fl.group(1), 16) if fl and fl.group(1) else None
            sz = re.search(r"sizeof (\d+)", body)
            r["size"] = int(sz.group(1)) if sz else 0
            r["fwd"] = "forward ref" in body
        elif k == "LF_FIELDLIST":
            r["members"] = [(m.group(1), int(m.group(2), 16), m.group(3), int(m.group(4))) for m in MEMBER.finditer(body)]
            r["enums"] = [(m.group(1), int(m.group(2))) for m in ENUMERATE.finditer(body)]
        elif k == "LF_POINTER":
            m = re.search(r"referent = 0x([0-9A-F]+)(?: \(([^)]*)\))?", body)
            r["ref"] = int(m.group(1), 16)
            r["refdesc"] = m.group(2)
        elif k == "LF_MODIFIER":
            m = re.search(r"referent = 0x([0-9A-F]+)(?: \(([^)]*)\))?, modifiers = (.*)$", body)
            r["ref"], r["refdesc"], r["mods"] = int(m.group(1), 16), m.group(2), m.group(3)
        elif k == "LF_ARRAY":
            m = re.search(r"size: (\d+), index type: .*?, element type: 0x([0-9A-F]+)(?: \(([^)]*)\))?", body)
            r["size"], r["elem"], r["elemdesc"] = int(m.group(1)), int(m.group(2), 16), m.group(3)
        elif k == "LF_BITFIELD":
            m = re.search(r"type = 0x([0-9A-F]+)(?: \(([^)]*)\))?, bit offset = (\d+), # bits = (\d+)", body)
            r["base"], r["basedesc"], r["bitoff"], r["bits"] = int(m.group(1), 16), m.group(2), int(m.group(3)), int(m.group(4))
        elif k == "LF_ENUM":
            fl = re.search(r"field list: 0x([0-9A-F]+), underlying type: 0x([0-9A-F]+)(?: \(([^)]*)\))?", body)
            if fl:
                r["fields"], r["under"], r["underdesc"] = int(fl.group(1), 16), int(fl.group(2), 16), fl.group(3)
        elif k == "LF_PROCEDURE":
            m = re.search(r"return type = 0x([0-9A-F]+)(?: \(([^)]*)\))?", body)
            r["ret"], r["retdesc"] = int(m.group(1), 16), m.group(2)
    return recs


class Types:
    def __init__(self, recs):
        self.recs = recs
        # forward refs → the complete definition with the same name. A few tags are defined twice with
        # different sizes (e.g. _KPCR / _KPRCB: a partial view from a public header next to the full one);
        # the largest definition is the kernel's own, the one `dt` shows.
        self.full = {}
        self.dupes = {}
        for ti, r in recs.items():
            if r["kind"] in ("LF_STRUCTURE", "LF_UNION", "LF_CLASS", "LF_ENUM") and not r.get("fwd") and r.get("fields"):
                prev = self.full.get(r["name"])
                if prev is None:
                    self.full[r["name"]] = ti
                elif recs[prev].get("size", 0) != r.get("size", 0):
                    self.dupes.setdefault(r["name"], set()).update([recs[prev].get("size", 0), r.get("size", 0)])
                    if r.get("size", 0) > recs[prev].get("size", 0):
                        self.full[r["name"]] = ti

    def resolve(self, ti):
        r = self.recs.get(ti)
        if r and r["kind"] in ("LF_STRUCTURE", "LF_UNION", "LF_CLASS", "LF_ENUM") and (r.get("fwd") or not r.get("fields")):
            return self.full.get(r["name"], ti)
        return ti

    def name(self, ti, desc=None):
        """C spelling of a type index."""
        if ti < 0x1000:
            return (desc or "?").replace(" ", " ")
        r = self.recs.get(ti)
        if not r:
            return "?"
        k = r["kind"]
        if k in ("LF_STRUCTURE", "LF_CLASS"):
            return ("struct " if not anon(r["name"]) else "") + r["name"]
        if k == "LF_UNION":
            return ("union " if not anon(r["name"]) else "") + r["name"]
        if k == "LF_ENUM":
            return "enum " + r["name"]
        if k == "LF_POINTER":
            inner = self.recs.get(r["ref"])
            if inner and inner["kind"] == "LF_PROCEDURE":
                return self.name(inner["ret"], inner["retdesc"]) + " (*)(…)"
            return self.name(r["ref"], r["refdesc"]) + "*"
        if k == "LF_MODIFIER":
            return r["mods"].replace(" | ", " ") + " " + self.name(r["ref"], r["refdesc"])
        if k == "LF_ARRAY":
            dims = []
            cur = r
            while cur and cur["kind"] == "LF_ARRAY":
                es = self.size(cur["elem"], cur["elemdesc"])
                dims.append(cur["size"] // es if es else 0)
                nxt = self.recs.get(cur["elem"]) if cur["elem"] >= 0x1000 else None
                if nxt and nxt["kind"] == "LF_ARRAY":
                    cur = nxt
                    continue
                return self.name(cur["elem"], cur["elemdesc"]) + "".join("[%d]" % d for d in dims)
        if k == "LF_BITFIELD":
            return self.name(r["base"], r["basedesc"])
        if k == "LF_PROCEDURE":
            return self.name(r["ret"], r["retdesc"]) + " (…)"
        return k

    def size(self, ti, desc=None):
        if ti < 0x1000:
            d = (desc or "").strip()
            if d.endswith("*"):
                return 8
            return SIMPLE_SIZE.get(d, 0)
        r = self.recs.get(self.resolve(ti))
        if not r:
            return 0
        k = r["kind"]
        if k in ("LF_STRUCTURE", "LF_UNION", "LF_CLASS", "LF_ARRAY"):
            return r.get("size", 0)
        if k == "LF_POINTER":
            return 8
        if k == "LF_MODIFIER":
            return self.size(r["ref"], r["refdesc"])
        if k == "LF_ENUM":
            return self.size(r.get("under", 0x74), r.get("underdesc") or "int")
        if k == "LF_BITFIELD":
            return self.size(r["base"], r["basedesc"])
        return 0

    def layout(self, ti, base=0, depth=0, out=None):
        """Members in offset order; anonymous nested structs/unions are expanded in place (as dt -r does)."""
        out = [] if out is None else out
        r = self.recs[self.resolve(ti)]
        fl = self.recs.get(r.get("fields")) if r.get("fields") else None
        for name, mt, mdesc, off in (fl or {}).get("members", []):
            rt = self.resolve(mt) if mt >= 0x1000 else mt
            mr = self.recs.get(rt) if rt >= 0x1000 else None
            item = {"off": base + off, "name": name, "type": self.name(mt, mdesc), "depth": depth}
            if mr and mr["kind"] == "LF_BITFIELD":
                item["bits"] = [mr["bitoff"], mr["bits"]]
            if mr and mr["kind"] in ("LF_STRUCTURE", "LF_UNION") and anon(mr["name"]):
                item["type"] = "union" if mr["kind"] == "LF_UNION" else "struct"
                out.append(item)
                self.layout(rt, base + off, depth + 1, out)
                continue
            out.append(item)
        return out


def anon(name):
    return not name or name.startswith("<") or "unnamed" in name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("types")
    ap.add_argument("names")
    ap.add_argument("out")
    for k in ("id", "module", "build", "pdb", "guid", "age", "label"):
        ap.add_argument("--" + k, required=k != "label")
    a = ap.parse_args()
    recs = parse(a.types)
    T = Types(recs)
    want = [l.strip() for l in open(a.names, encoding="utf-8") if l.strip() and not l.startswith("#")]
    structs, missing = {}, []
    for tag in want:
        ti = T.full.get(tag)
        if ti is None:
            missing.append(tag)
            continue
        r = recs[ti]
        if r["kind"] == "LF_ENUM":
            fl = recs.get(r["fields"]) or {}
            structs[tag] = {"kind": "enum", "size": T.size(ti), "values": [[n, v] for n, v in fl.get("enums", [])]}
            continue
        structs[tag] = {"kind": "union" if r["kind"] == "LF_UNION" else "struct", "size": r["size"], "fields": T.layout(ti)}
    prof = {
        "id": a.id, "label": a.label or "", "module": a.module, "build": a.build,
        "pdb": a.pdb, "guid": a.guid, "age": a.age,
        "source": "https://msdl.microsoft.com/download/symbols/%s/%s%s/%s" % (a.pdb, a.guid, a.age, a.pdb),
        "types": structs,
    }
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(prof, f, ensure_ascii=False, indent=1, sort_keys=False)
        f.write("\n")
    print("types %d, missing %d %s" % (len(structs), len(missing), missing), file=sys.stderr)
    for tag in want:
        if tag in T.dupes:
            print("  %s: %d definitions with sizes %s, kept %d" % (tag, len(T.dupes[tag]), sorted(T.dupes[tag]), structs[tag]["size"]), file=sys.stderr)


if __name__ == "__main__":
    main()
