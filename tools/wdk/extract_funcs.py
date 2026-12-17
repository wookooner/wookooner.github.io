#!/usr/bin/env python3
"""Pull function declarations (return type, parameter types, SAL annotations) out of the WDK kernel headers.

Research tool for the trace model (docs/kernel-map/RESEARCH.md, G7-c): the glossary notes carry each parameter's
direction ([in]/[out]) from Microsoft Learn but not its C type, and nothing about IRQL or lock effects in machine
readable form. The headers have both. Not wired into the site build yet.

Headers: the same NuGet package as extract_structs.py (Microsoft.Windows.WDK.x64), km/wdm.h, km/ntddk.h, km/ntifs.h.

Usage: python3 -I tools/wdk/extract_funcs.py <hdr dir> <names.txt> <out.json>
  names.txt: one function name per line; only those are kept. First declaration wins (wdm, ntddk, ntifs).
"""
import json
import re
import sys

HEADERS = ["wdm.h", "ntddk.h", "ntifs.h"]


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def balanced(text, start):
    """index just past the parenthesis that closes the one at text[start]"""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


SAL = re.compile(r"\b(_[A-Z][A-Za-z0-9_]*_|__drv_[A-Za-z0-9_]+|IN|OUT|OPTIONAL)\b")  # IN/OUT/OPTIONAL: pre-SAL macros


def take_annotations(text):
    """split leading SAL annotations (with their arguments) off a declaration fragment"""
    notes, rest, i = [], [], 0
    while i < len(text):
        m = SAL.match(text, i)
        if m:
            j = m.end()
            k = j
            while k < len(text) and text[k] in " \t\n":
                k += 1
            if k < len(text) and text[k] == "(":
                end = balanced(text, k)
                notes.append(re.sub(r"\s+", " ", text[m.start():end]))
                i = end
            else:
                notes.append(m.group(1))
                i = j
            continue
        rest.append(text[i])
        i += 1
    return notes, re.sub(r"\s+", " ", "".join(rest)).strip()


def split_params(body):
    out, depth, cur = [], 0, []
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur))
    return out


def parse_param(p):
    notes, decl = take_annotations(p)
    if decl in ("VOID", "void", ""):
        return None
    m = re.match(r"(.*?)([A-Za-z_][A-Za-z0-9_]*)\s*(\[[^\]]*\])?$", decl)
    if not m or not m.group(1).strip():
        return {"name": "", "type": decl, "sal": notes}
    return {"name": m.group(2), "type": (m.group(1) + (m.group(3) or "")).strip(), "sal": notes}


def direction(sal):
    """SAL direction in the vocabulary of the notes' parameter tables (in / out / in,out, optional)"""
    words = " ".join(sal)
    legacy = set(sal)
    d = ("in,out" if re.search(r"\b_Inout", words) or {"IN", "OUT"} <= legacy else
         "out" if re.search(r"\b_Out", words) or "OUT" in legacy else
         "in" if re.search(r"\b_In", words) or "IN" in legacy else "")
    return d + (",optional" if re.search(r"_opt_", words) or "OPTIONAL" in legacy else "") if d else ""


def irql(sal):
    out = {}
    for s in sal:
        m = re.match(r"(_IRQL_requires_max_|_IRQL_requires_min_|_IRQL_requires_|_IRQL_raises_)\((.*)\)$", s)
        if m:
            out[m.group(1).strip("_")] = m.group(2).strip()
        elif s in ("_IRQL_saves_", "_IRQL_restores_", "_IRQL_saves_global_", "_IRQL_restores_global_"):
            out[s.strip("_")] = True
    return out


def locks(sal):
    return [s for s in sal if re.match(r"_(Acquires|Releases)_(lock|exclusive_lock|shared_lock|nonreentrant_lock)_\(|_Requires_lock_", s)]


def extract(text, names):
    text = strip_comments(text)
    found = {}
    for name in names:
        for m in re.finditer(r"(?m)^[ \t]*" + re.escape(name) + r"[ \t]*\(", text):
            close = balanced(text, m.end() - 1)
            if close < 0 or not re.match(r"\s*;", text[close:]):
                continue
            head_start = max(text.rfind(";", 0, m.start()), text.rfind("}", 0, m.start()), text.rfind("{", 0, m.start()))
            head = "\n".join(l for l in text[head_start + 1:m.start()].split("\n") if not l.strip().startswith("#"))
            notes, ret = take_annotations(head)
            ret = re.sub(r"\b(NTKERNELAPI|NTSYSAPI|NTSYSCALLAPI|NTHALAPI|DECLSPEC_DEPRECATED_DDK\w*|__declspec\([^)]*\)|FORCEINLINE|extern|"
                         r"DECLSPEC_\w+|_DECL_HAL_KE_IMPORT|NTAPI|FASTCALL|__cdecl|__stdcall)\b", "", ret)
            ret = re.sub(r"\s+", " ", ret).strip()
            if not ret or "#" in ret or "=" in ret:
                continue
            params = [p for p in map(parse_param, split_params(text[m.end():close - 1])) if p]
            for p in params:
                p["dir"] = direction(p["sal"])
            found[name] = {"returns": ret, "sal": notes, "irql": irql(notes), "locks": locks(notes), "params": params}
            break
    return found


def main():
    hdr, names_file, out = sys.argv[1:4]
    names = [l.strip() for l in open(names_file, encoding="utf-8") if l.strip()]
    result = {}
    for h in HEADERS:
        text = open(f"{hdr}/{h}", encoding="utf-8", errors="replace").read()
        for k, v in extract(text, [n for n in names if n not in result]).items():
            v["header"] = h
            result[k] = v
    json.dump(result, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"{len(result)}/{len(names)} functions", file=sys.stderr)


if __name__ == "__main__":
    main()
