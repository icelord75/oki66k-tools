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
"""
import re
import sys

# dasm662 code line: "<label:> MNEM operands ; ADDR DD LRB USP HEXBYTES"
DASM = re.compile(r"^(?:\S+:)?\s+([A-Z][A-Z0-9]*)\b[^;]*;\s+([0-9A-F]{4})\s+([01?])\s+\S+\s+\S+\s+([0-9A-F]+)\s*$")


def read_dasm(path):
    insns = {}
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = DASM.match(ln.rstrip("\n"))
        if not m:
            continue
        mnem, addr, dd, hexb = m.groups()
        if mnem in ("DB", "DW"):
            continue
        insns[int(addr, 16)] = (len(hexb) // 2, dd, mnem)
    return insns


def read_ghidra(path):
    insns = {}
    for ln in open(path, encoding="utf-8"):
        f = ln.split()
        if len(f) != 4:
            continue
        insns[int(f[0], 16)] = (int(f[1]), f[2], f[3].split("_")[0].upper())
    return insns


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
    sys.exit(1 if any(diffs.values()) else 0)


if __name__ == "__main__":
    main()
