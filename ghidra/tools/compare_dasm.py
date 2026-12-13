#!/usr/bin/env python3
"""
Compare Ghidra's disassembly with dasm662 on the same ROM.

  compare_dasm.py <dasm662 listing> <DumpInsns.java output> [--show N]

Both tools must agree on where every instruction starts, how long it is and
in which DD mode (word=1/byte=0) it was decoded (seen as the mnemonic). Only
addresses that both tools disassembled are compared; code that only one of
them reached is counted separately. Exit code 0 when there are no length or mnemonic
differences, 1 otherwise.

Ghidra mnemonics are constructor names (ST_A_zp, STB_A_off ...); the part
before the first '_' is compared with the dasm662 mnemonic.

When the Ghidra dump has LRB and USP columns (PropagateLRB.java), they are
compared with the LRB/USP columns of dasm662 too, for information only (not
in the exit code): dasm662 keeps the value of the first path that reaches an
address and does not follow MOV LRB,A or POPS LRB, while PropagateLRB gives
a value only where all paths agree.
"""
import re
import sys

# dasm662 code line: "<label:> MNEM operands ; ADDR DD LRB USP HEXBYTES"
# (LRB column = LRB*8, the address of r0; dasm662 prints DD/LRB/USP after
# the instruction)
DASM = re.compile(r"^(?:\S+:)?\s+([A-Z][A-Z0-9]*)\b([^;]*);\s+([0-9A-F]{4})\s+([01?])\s+(\S+)\s+(\S+)\s+([0-9A-F]+)\s*$")
# instructions that write LRB or USP: their dasm662 columns show the new value
WRITES = re.compile(r"^(?!CMP)[A-Z]+\s+(LRB|USP)\b|^XCHG\b.*\b(LRB|USP)\b|^PUSHU|^POPU")


regs = {}       # dasm662 LRB/USP columns at instructions that do not write them
gregs = {}      # Ghidra LRB/USP register values, same format


def read_dasm(path):
    insns = {}
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = DASM.match(ln.rstrip("\n"))
        if not m:
            continue
        mnem, ops, addr, dd, lrb, usp, hexb = m.groups()
        if mnem in ("DB", "DW"):
            continue
        insns[int(addr, 16)] = (len(hexb) // 2, dd, mnem)
        if not WRITES.match(mnem + " " + ops.strip()):
            regs[int(addr, 16)] = (None if "?" in lrb else lrb, None if "?" in usp else usp)
    return insns


def read_ghidra(path):
    insns = {}
    for ln in open(path, encoding="utf-8"):
        f = ln.split()
        if len(f) not in (4, 6):
            continue
        insns[int(f[0], 16)] = (int(f[1]), f[2], f[3].split("_")[0].upper())
        if len(f) == 6:
            lrb = None if f[4] == "?" else int(f[4], 16)
            usp = None if f[5] == "?" else int(f[5], 16)
            gregs[int(f[0], 16)] = (
                None if lrb is None else "%01X%02X" % (lrb >> 5, (lrb & 0x1F) << 3),
                None if usp is None else "%03X" % usp)
    return insns


def compare_regs(both, show):
    """LRB/USP: Ghidra (PropagateLRB) against dasm662, for information."""
    for k, name in ((0, "LRB*8"), (1, "USP")):
        agree, differ, only_d, only_g, page = 0, [], 0, 0, 0
        for a in both:
            if a not in regs or a not in gregs:
                continue
            dv, gv = regs[a][k], gregs[a][k]
            if dv is None and gv is None:
                continue
            if gv is None:
                only_d += 1
            elif dv is None:
                only_g += 1
            elif dv == gv:
                agree += 1
            elif k == 0 and dv[:-2] == gv[:-2]:
                # PropagateLRB merges LRB values with the same off() page
                # (LRB >> 5) and writes page << 5; dasm662 keeps the first path
                page += 1
            else:
                differ.append(a)
        print("%s: same %d, different %d, known only to dasm662 %d, only to Ghidra %d%s"
              % (name, agree, len(differ), only_d, only_g,
                 ", same off() page %d" % page if k == 0 else ""))
        for a in differ[:show]:
            print("  %04X  dasm662 %s | Ghidra %s" % (a, regs[a][k], gregs[a][k]))


def main():
    args = sys.argv[1:]
    show = 20
    if "--show" in args:
        k = args.index("--show")
        show = int(args[k + 1])
        del args[k:k + 2]
    if len(args) != 2:
        sys.exit(__doc__.strip())
    d = read_dasm(args[0])
    g = read_ghidra(args[1])
    both = sorted(set(d) & set(g))
    only_d = sorted(set(d) - set(g))
    only_g = sorted(set(g) - set(d))

    # The DD columns are not compared directly: dasm662 prints DD after the
    # instruction, Ghidra's context is DD before it. A DD-dependent opcode has
    # different mnemonics in the two modes (ST/STB, CMP/CMPB ...), so equal
    # length and mnemonic means both tools decoded it in the same mode.
    diffs = {"length": [], "mnemonic (DD mode)": []}
    for a in both:
        dl, ddd, dm = d[a]
        gl, gdd, gm = g[a]
        if dl != gl:
            diffs["length"].append(a)
        elif dm != gm:
            diffs["mnemonic (DD mode)"].append(a)

    print("dasm662: %d instructions, Ghidra: %d, both: %d" % (len(d), len(g), len(both)))
    print("only dasm662: %d, only Ghidra: %d" % (len(only_d), len(only_g)))
    for kind, lst in diffs.items():
        print("%s differences: %d" % (kind, len(lst)))
        for a in lst[:show]:
            print("  %04X  dasm662 len=%d DD=%s %-6s | Ghidra len=%d DD=%s %s"
                  % ((a,) + d[a] + g[a]))
    for name, lst in (("only dasm662", only_d), ("only Ghidra", only_g)):
        if lst and show:
            runs = []
            for a in lst:
                if runs and a - runs[-1][1] <= 4:
                    runs[-1][1] = a
                else:
                    runs.append([a, a])
            print("%s ranges (%d): %s" % (name, len(runs), " ".join(
                "%04X-%04X" % (s, e) if s != e else "%04X" % s for s, e in runs[:show])))
    if gregs:
        compare_regs(both, show)
    sys.exit(1 if any(diffs.values()) else 0)


if __name__ == "__main__":
    main()
