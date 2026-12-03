"""dfhack-lite layout generator.

Takes DFHack 0.47.05-r8's own layout knowledge (symbols.xml global addresses and
ruby-autogen-win.rb computed struct offsets / vmethod slots) and emits a plain C
header for one exact DF binary. None of DFHack's runtime (console, Lua, Ruby, RPC,
plugin loop, per-frame hooks) is carried over: only the data.

Usage:
  python gen_layout.py --out dfl_layout.h            # write header
  python gen_layout.py --check ../df_accel.c          # cross-check hand constants, exit 1 on mismatch
"""
from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HACK: Path | None = None  # pass --hack-dir
SYMBOLS = Path("symbols.xml")
RUBY = Path("ruby-autogen-win.rb")


def set_hack_dir(hack: Path) -> None:
    """Point at a DFHack 0.47.05-r8 install's hack/ folder (symbols.xml + ruby/ruby-autogen-win.rb)."""
    global SYMBOLS, RUBY
    SYMBOLS = hack / "symbols.xml"
    RUBY = hack / "ruby" / "ruby-autogen-win.rb"
TABLE = "v0.47.05 SDL win64"
STAMP = 0x6011FB69
IMAGE_BASE = 0x140000000

# What the accelerator needs. Add entries here as new hotspots are hooked.
GLOBALS = ["world", "cur_year"]
PATHS = {  # C name -> (root type, dotted field path)
    "WORLD_HISTORY_OFF": ("World", "history"),
    "WH_EVENTS_OFF": ("WorldHistory", "events"),
    "WH_FIGURES_OFF": ("WorldHistory", "figures"),
    "WH_COLLECTIONS_ALL_OFF": ("WorldHistory", "event_collections.all"),
    "WORLD_ENTITIES_ALL_OFF": ("World", "entities.all"),
    "WORLD_WORLD_DATA_OFF": ("World", "world_data"),
    "WDATA_SITES_OFF": ("WorldData", "sites"),
    "EV_YEAR_OFF": ("HistoryEvent", "year"),
    "EV_ID_OFF": ("HistoryEvent", "id"),
    "HF_DIED_YR_OFF": ("HistoricalFigure", "died_year"),
    "HF_ID_OFF": ("HistoricalFigure", "id"),
}
VMETHODS = {  # C name -> (class, method)  value = byte offset in vtable
    "VOFF_EV_GET_TYPE": ("HistoryEvent", "getType"),
    "VOFF_EV_GET_REL_HF": ("HistoryEvent", "getRelatedHistfigIDs"),
    "VOFF_EV_IS_REL_HF": ("HistoryEvent", "isRelatedToHistfigID"),
}

CLASS_RE = re.compile(r"^class (\w+) < MemHack::(Compound|OtherVectors)")
FIELD_RE = re.compile(r"^\s*field\(:(\w+), (\d+)\) \{")
COMPOUND_RE = re.compile(r"^\s*compound\(:(\w+)\) \{")
GLOBAL_RE = re.compile(r"^\s*global :(\w+)")
SIZEOF_RE = re.compile(r"^\s*sizeof (\d+)")
VM_DEF_RE = re.compile(r"^\s*def (\w+)\(")
VM_CALL_RE = re.compile(r"DFHack\.vmethod_call\(self, (\d+)")


def load_symbols() -> dict[str, int]:
    root = ET.parse(SYMBOLS).getroot()
    for t in root.iter("symbol-table"):
        if t.get("name") != TABLE:
            continue
        stamp = t.find("binary-timestamp")
        if stamp is None or int(stamp.get("value"), 16) != STAMP:
            raise SystemExit(f"{TABLE}: binary-timestamp mismatch")
        out = {}
        for g in t.iter("global-address"):
            if g.get("value"):
                out[g.get("name")] = int(g.get("value"), 16)
        return out
    raise SystemExit(f"symbol table {TABLE!r} not found")


class Node:
    __slots__ = ("offset", "children", "ref")

    def __init__(self, offset: int):
        self.offset = offset
        self.children: dict[str, Node] = {}
        self.ref: str | None = None  # named type this field is (global :X)


def load_ruby() -> tuple[dict[str, Node], dict[str, int], dict[str, dict[str, int]]]:
    classes: dict[str, Node] = {}
    sizes: dict[str, int] = {}
    vmethods: dict[str, dict[str, int]] = {}
    cur: str | None = None
    stack: list[tuple[Node, int]] = []  # (node, brace depth at which it was opened)
    depth = 0
    pending_def: str | None = None
    for line in RUBY.open(encoding="utf-8", errors="replace"):
        m = CLASS_RE.match(line)
        if m:
            cur = m.group(1)
            classes[cur] = Node(0)
            vmethods[cur] = {}
            stack = [(classes[cur], 0)]
            depth = 0
            continue
        if cur is None:
            continue
        if line.startswith("end"):
            cur = None
            continue
        if depth == 0:
            ms = SIZEOF_RE.match(line)
            if ms:
                sizes[cur] = int(ms.group(1))
            md = VM_DEF_RE.match(line)
            if md:
                pending_def = md.group(1)
                continue
            if pending_def:
                mc = VM_CALL_RE.search(line)
                if mc:
                    vmethods[cur][pending_def] = int(mc.group(1))
                pending_def = None
        mf = FIELD_RE.match(line)
        opens, closes = line.count("{"), line.count("}")
        if mf:
            parent = stack[-1][0]
            node = Node(int(mf.group(2)))
            parent.children[mf.group(1)] = node
            depth += opens - closes
            stack.append((node, depth))
            continue
        if stack and len(stack) > 1:
            mg = GLOBAL_RE.match(line)
            # only the field's direct type counts, not a pointer's target
            if mg and depth == stack[-1][1] and stack[-1][0].ref is None and not stack[-1][0].children:
                stack[-1][0].ref = mg.group(1)
        depth += opens - closes
        while len(stack) > 1 and depth < stack[-1][1]:
            stack.pop()
    return classes, sizes, vmethods


def resolve(classes: dict[str, Node], root: str, path: str) -> int:
    node = classes[root]
    total = 0
    for part in path.split("."):
        while part not in node.children and node.ref:
            node = classes[node.ref]
        if part not in node.children:
            raise KeyError(f"{root}.{path}: no field {part!r}")
        node = node.children[part]
        total += node.offset
    return total


def build() -> dict[str, int]:
    syms = load_symbols()
    classes, _sizes, vms = load_ruby()
    vals: dict[str, int] = {}
    for g in GLOBALS:
        vals[f"G_{g.upper()}_RVA"] = syms[g] - IMAGE_BASE
    for name, (root, path) in PATHS.items():
        vals[name] = resolve(classes, root, path)
    for name, (cls, meth) in VMETHODS.items():
        vals[name] = vms[cls][meth]
    return vals


def derived(v: dict[str, int]) -> dict[str, int]:
    """Values in df_accel.c's own naming, derived from generated layout."""
    w, wh = v["G_WORLD_RVA"], v["G_WORLD_RVA"] + v["WORLD_HISTORY_OFF"]
    return {
        "CUR_YEAR_RVA": v["G_CUR_YEAR_RVA"],
        "EV_BEG_RVA": wh + v["WH_EVENTS_OFF"],
        "EV_END_RVA": wh + v["WH_EVENTS_OFF"] + 8,
        "HF_BEG_RVA": wh + v["WH_FIGURES_OFF"],
        "HF_END_RVA": wh + v["WH_FIGURES_OFF"] + 8,
        "COL_BEG_RVA": wh + v["WH_COLLECTIONS_ALL_OFF"],
        "COL_END_RVA": wh + v["WH_COLLECTIONS_ALL_OFF"] + 8,
        "ENT_BEG_RVA": w + v["WORLD_ENTITIES_ALL_OFF"],
        "ENT_END_RVA": w + v["WORLD_ENTITIES_ALL_OFF"] + 8,
        "WORLD_DATA_RVA": w + v["WORLD_WORLD_DATA_OFF"],
        "WDATA_SITES_OFF": v["WDATA_SITES_OFF"],
        "EV_YEAR_OFF": v["EV_YEAR_OFF"],
        "EV_ID_OFF": v["EV_ID_OFF"],
        "HF_DIED_YR_OFF": v["HF_DIED_YR_OFF"],
        "HF_ID_OFF": v["HF_ID_OFF"],
        "VSLOT_GET_TYPE": v["VOFF_EV_GET_TYPE"] // 8,
        "VSLOT_GET_REL": v["VOFF_EV_GET_REL_HF"] // 8,
        "VSLOT_IS_REL": v["VOFF_EV_IS_REL_HF"] // 8,
    }


def eval_c_define(expr: str) -> int:
    expr = re.sub(r"(0x[0-9a-fA-F]+|\d+)u\b", r"\1", expr.split("/*")[0].strip())
    if not re.fullmatch(r"[0-9a-fA-Fx()+\-*/<> ]+", expr):
        raise ValueError(expr)
    return int(eval(expr.replace("/", "//")))  # noqa: S307 - digits/operators only


def check(c_path: Path, vals: dict[str, int]) -> int:
    want = derived(vals)
    text = c_path.read_text(encoding="utf-8")
    bad = 0
    for name, exp in want.items():
        m = re.search(rf"^#define {name}\s+(.+)$", text, re.M)
        if not m:
            print(f"MISSING {name} (generated 0x{exp:x})")
            bad += 1
            continue
        got = eval_c_define(m.group(1))
        ok = got == exp
        bad += not ok
        print(f"{'OK  ' if ok else 'DIFF'} {name:18s} hand=0x{got:x} dfhack=0x{exp:x}")
    print(f"checked={len(want)} mismatches={bad}")
    return 1 if bad else 0


def write_header(out: Path, vals: dict[str, int]) -> None:
    lines = [
        "/* GENERATED by accel/dfhack_lite/gen_layout.py from DFHack 0.47.05-r8",
        f" * symbols.xml ({TABLE}, stamp 0x{STAMP:08X}) + ruby-autogen-win.rb. Do not edit. */",
        "#pragma once",
        f"#define DFL_EXPECTED_STAMP 0x{STAMP:08X}u",
    ]
    for k, v in {**vals, **{f"DFL_{k}": x for k, x in derived(vals).items()}}.items():
        lines.append(f"#define {k} 0x{v:x}u")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(lines) - 4} defines)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--check", type=Path)
    ap.add_argument("--hack-dir", type=Path, required=True, help="DFHack install hack/ folder")
    a = ap.parse_args()
    set_hack_dir(a.hack_dir)
    vals = build()
    rc = 0
    if a.out:
        write_header(a.out, vals)
    if a.check:
        rc = check(a.check, vals)
    if not (a.out or a.check):
        for k, v in vals.items():
            print(f"{k} = 0x{v:x}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
