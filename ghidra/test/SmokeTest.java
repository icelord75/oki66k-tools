// CI smoke test on ghidra/test/smoke.asm (assembled with asm662 -m 66911).
// Run after SeedVectors:
//   analyzeHeadless <proj> smoke -import smoke.bin -processor OKI:66911:LE:16:p13
//     -preScript SeedVectors.java -postScript SmokeTest.java p13
// The argument is the language variant: "p13" checks the P13 VCAL return ABI,
// "default" checks that no VCAL assumption is made. Prints SMOKE OK or
// SMOKE FAILED. Part of oki66k-tools.
//@category OKI66K
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class SmokeTest extends GhidraScript {
    private int failures = 0;

    private void check(boolean ok, String what) {
        println((ok ? "  ok   - " : "  FAIL - ") + what);
        if (!ok) failures++;
    }

    private String mnem(long a) {
        Instruction i = getInstructionAt(toAddr(a));
        return i == null ? "(none)" : i.getMnemonicString();
    }

    private String fname(long a) {
        Function f = getFunctionAt(toAddr(a));
        return f == null ? "(none)" : f.getName();
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        boolean p13 = args.length == 0 || args[0].equals("p13");
        println("smoke test, variant " + (p13 ? "p13" : "default"));

        // vectors and handler names (SeedVectors + pspec vec_* symbols)
        check(fname(0x0038).equals("isr_RESET"), "RESET handler named isr_RESET: " + fname(0x0038));
        check(fname(0x0051).equals("isr_CRANK"), "vector 0x0A handler named isr_CRANK: " + fname(0x0051));
        check(fname(0x0052).equals("isr_SERIAL"), "vector 0x20 handler named isr_SERIAL: " + fname(0x0052));
        check(fname(0x0053).equals("isr_shared"), "shared stub named isr_shared: " + fname(0x0053));
        check(fname(0x004E).equals("vcal_0"), "VCAL 0 service named vcal_0: " + fname(0x004E));
        check(fname(0x004C).equals("vcal_1"), "VCAL 1 service named vcal_1: " + fname(0x004C));

        // decoding and DD
        check(mnem(0x0038).equals("LB_A_imm"), "LB A,#12h at 0038: " + mnem(0x0038));
        check(mnem(0x003A).equals("VCAL_1"), "VCAL 1 at 003A: " + mnem(0x003A));
        if (p13) {
            check(mnem(0x003B).equals("ST_A_zp"), "word ST after VCAL 1 (P13 ABI): " + mnem(0x003B));
        } else {
            check(mnem(0x003B).equals("STB_A_zp"), "no VCAL assumption, STB after VCAL 1: " + mnem(0x003B));
        }
        check(mnem(0x003D).equals("VCAL_0"), "VCAL 0 at 003D: " + mnem(0x003D));
        check(mnem(0x003E).equals("STB_A_zp"), "byte STB after VCAL 0: " + mnem(0x003E));
        check(mnem(0x0040).equals("L_A_zp"), "L A,m_cap at 0040: " + mnem(0x0040));
        check(mnem(0x0042).equals("ST_A_zp"), "ST A,m_ign1 at 0042: " + mnem(0x0042));

        // M66911 SFR names in the DATA space
        Address dataCap = currentProgram.getAddressFactory().getAddressSpace("DATA").getAddress(0x58);
        Symbol cap = getSymbolAt(dataCap);
        check(cap != null && cap.getName().equals("m_cap"), "DATA:0058 is m_cap: " + cap);
        boolean refCap = false;
        Instruction l = getInstructionAt(toAddr(0x0040));
        if (l != null) {
            for (Reference r : l.getReferencesFrom()) {
                if (r.getToAddress().equals(dataCap)) refCap = true;
            }
        }
        check(refCap, "L A,m_cap references DATA:0058");

        // byte registers overlay the word registers: erN = r(2N+1):r(2N),
        // so a write to r1 changes er0 (needed for MUL/DIV operands)
        for (int n = 0; n < 4; n++) {
            Register er = currentProgram.getRegister("er" + n);
            Register lo = currentProgram.getRegister("r" + (2 * n));
            Register hi = currentProgram.getRegister("r" + (2 * n + 1));
            check(er != null && lo != null && hi != null
                    && lo.getBaseRegister().equals(er) && hi.getBaseRegister().equals(er)
                    && lo.getLeastSignificantBitInBaseRegister() == 0
                    && hi.getLeastSignificantBitInBaseRegister() == 8,
                    "r" + (2 * n) + "/r" + (2 * n + 1) + " are the low/high bytes of er" + n);
        }

        // call flow
        check(getFunctionAt(toAddr(0x0049)) != null, "CAL target 0049 became a function");

        // ImportSym: a name that moved to another address in the symbol file
        // leaves the old address; labels from other sources stay
        importSymMovedName();

        // PropagateLRB: LRB/USP values for off() and n[USP] in subroutines
        lrbUspPropagation();

        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            emu.writeRegister("PC", 0x100);
            emu.writeRegister("PSWH", 0x02);
            check(emu.step(monitor) && emu.readRegister("PSWH").intValue() == 0x82,
                  "SC updates PSWH carry flag");
            check(emu.step(monitor) && emu.step(monitor) &&
                  emu.getExecutionAddress().getOffset() == 0x106,
                  "XORB PSWH,80h clears carry for JLT");
            check(emu.step(monitor) && emu.step(monitor) && emu.step(monitor) &&
                  emu.getExecutionAddress().getOffset() == 0x10b,
                  "MB PSWH.6,C sets zero flag for JNE");
            check(emu.step(monitor) && emu.step(monitor) &&
                  emu.getExecutionAddress().getOffset() == 0x111,
                  "XORB PSWH,40h toggles zero flag for JNE");
            emu.writeRegister("PC", 0x120);
            check(emu.step(monitor) && emu.readRegister("PSWH").testBit(6),
                  "LB zero sets zero flag");
            check(emu.step(monitor) && !emu.readRegister("PSWH").testBit(6),
                  "L nonzero clears zero flag");

            // DIVB: A / r0 -> A, rest r1; DIV: er0:A / er2 -> er0:A, rest er1.
            // C = divisor 0 (P13 0x348E: DIV; JLT gives phase 0 for interval 0)
            emu.writeRegister("PC", 0x1A0);
            emu.writeRegister("PSWH", 0x80);
            emu.writeRegister("A", 0x0123);
            emu.writeRegister("r0", 0x0A);
            check(emu.step(monitor) && emu.readRegister("A").intValue() == 0x1D
                    && emu.readRegister("r1").intValue() == 1
                    && !emu.readRegister("PSWH").testBit(7),
                  "DIVB 123h/0Ah: A 1Dh, r1 1, C 0: A " + emu.readRegister("A").toString(16)
                  + " r1 " + emu.readRegister("r1").toString(16));
            emu.writeRegister("PSWH", 0x80);
            emu.writeRegister("er0", 0x0002);
            emu.writeRegister("A", 0xB1E1);
            emu.writeRegister("er2", 0x0010);
            check(emu.step(monitor) && emu.readRegister("er0").intValue() == 0
                    && emu.readRegister("A").intValue() == 0x2B1E
                    && emu.readRegister("er1").intValue() == 1
                    && !emu.readRegister("PSWH").testBit(7),
                  "DIV 2B1E1h/10h: er0:A 0:2B1Eh, er1 1, C 0: er0 "
                  + emu.readRegister("er0").toString(16) + " A " + emu.readRegister("A").toString(16)
                  + " er1 " + emu.readRegister("er1").toString(16));
            // the real CPU goes on with C = 1; Ghidra's emulator stops at the
            // division, after C is written
            emu.writeRegister("PC", 0x1A0);
            emu.writeRegister("PSWH", 0x00);
            emu.writeRegister("A", 0x0123);
            emu.writeRegister("r0", 0);
            boolean st = emu.step(monitor);
            check(emu.readRegister("PSWH").testBit(7),
                  "DIVB by 0 sets C (emulator: step " + st + ", " + emu.getLastError() + ")");
            emu.writeRegister("PC", 0x1A2);
            emu.writeRegister("PSWH", 0x00);
            emu.writeRegister("er0", 0x0002);
            emu.writeRegister("A", 0xB1E1);
            emu.writeRegister("er2", 0);
            st = emu.step(monitor);
            check(emu.readRegister("PSWH").testBit(7),
                  "DIV by 0 sets C, JLT taken (emulator: step " + st + ", " + emu.getLastError() + ")");

            accPswByAddress(emu);
        } finally {
            emu.dispose();
        }
        println(failures == 0 ? "SMOKE OK" : "SMOKE FAILED: " + failures + " check(s)");
    }

    // run one instruction at pc with DD = dd, A = a and PSW = psw
    private boolean stepAt(EmulatorHelper emu, long pc, int dd, int a, int psw) throws Exception {
        emu.writeRegister("PC", pc);
        emu.setContextRegister(currentProgram.getRegister("DD"), BigInteger.valueOf(dd));
        emu.writeRegister("A", a);
        emu.writeRegister("PSW", psw);
        return emu.step(monitor);
    }

    private String hex(EmulatorHelper emu, String reg) {
        return emu.readRegister(reg).toString(16);
    }

    // SFR 04-07 are PSW and ACC: an access through the data address must use
    // the registers (P13 05F7: STB A,ACCH before MUL), not a DATA cell
    private void accPswByAddress(EmulatorHelper emu) throws Exception {
        check(stepAt(emu, 0x1B0, 1, 0x00FF, 0) && emu.readRegister("A").intValue() == 0x0100,
              "INC ACC increments A: " + hex(emu, "A"));
        check(stepAt(emu, 0x1B3, 1, 0x1234, 0) && emu.readRegister("AL").intValue() == 0x12,
              "LB A,ACCH loads AH into AL: " + hex(emu, "A"));
        check(stepAt(emu, 0x1B5, 0, 0x0056, 0) && emu.readRegister("A").intValue() == 0x5656,
              "STB A,ACCH writes AH: " + hex(emu, "A"));
        check(stepAt(emu, 0x1B7, 0, 0x8000, 0) && emu.readRegister("PSWH").testBit(7),
              "MB C,ACCH.7 reads A.15: PSWH " + hex(emu, "PSWH"));
        check(stepAt(emu, 0x1BA, 0, 0x0000, 0x005A) && emu.readRegister("AL").intValue() == 0x5A,
              "LB A,PSW loads PSWL: " + hex(emu, "A"));
        check(stepAt(emu, 0x1BC, 0, 0x0000, 0) && emu.readRegister("PSWH").testBit(6)
                && emu.readRegister("A").intValue() == 0,
              "L A,ACC keeps A and sets Z for A = 0: PSWH " + hex(emu, "PSWH"));
        check(stepAt(emu, 0x1BE, 1, 0x8001, 0) && emu.readRegister("A").intValue() == 0x0002
                && emu.readRegister("PSWH").testBit(7),
              "SLL ACC shifts A, C <- A.15: A " + hex(emu, "A") + " PSWH " + hex(emu, "PSWH"));
        check(stepAt(emu, 0x1C1, 0, 0x0002, 0) && emu.readRegister("AL").intValue() == 0x33,
              "LCB A,01F0h[ACC] indexes by A: " + hex(emu, "A"));
    }

    // LRB or USP register value at a (hex), "-" if none
    private String reg(String name, long a) {
        BigInteger v = currentProgram.getProgramContext().getValue(
                currentProgram.getRegister(name), toAddr(a), false);
        return v == null ? "-" : v.toString(16);
    }

    private void lrbUspPropagation() throws Exception {
        AddressSpace data = currentProgram.getAddressFactory().getAddressSpace("DATA");
        // a value left from an earlier run (or set by hand) must go
        currentProgram.getProgramContext().setValue(currentProgram.getRegister("LRB"),
                toAddr(0x16E), toAddr(0x16F), BigInteger.valueOf(0x99));
        for (int pass = 1; pass <= 2; pass++) {
            runScript("PropagateLRB.java");
            String p = "PropagateLRB pass " + pass + ": ";
            check(reg("LRB", 0x15A).equals("41") && reg("USP", 0x15A).equals("180"),
                    p + "lrb_sub entry LRB 41, USP 180: " + reg("LRB", 0x15A) + " " + reg("USP", 0x15A));
            check(reg("LRB", 0x166).equals("41") && reg("LRB", 0x16A).equals("76"),
                    p + "lrb_keep LRB 41 at entry, 76 after MOV: " + reg("LRB", 0x166) + " " + reg("LRB", 0x16A));
            check(reg("LRB", 0x14D).equals("41"),
                    p + "LRB 41 after CAL lrb_keep (PUSHS/POPS LRB): " + reg("LRB", 0x14D));
            check(reg("LRB", 0x153).equals("41") && reg("LRB", 0x156).equals("21"),
                    p + "MOV LRB,#21h changes LRB: " + reg("LRB", 0x153) + ", then " + reg("LRB", 0x156));
            check(reg("LRB", 0x16E).equals("-") && reg("USP", 0x16E).equals("180"),
                    p + "lrb_mixed called with LRB 41/21: no LRB (old value removed), USP 180: "
                    + reg("LRB", 0x16E) + " " + reg("USP", 0x16E));
            Bookmark b = currentProgram.getBookmarkManager().getBookmark(toAddr(0x16E),
                    BookmarkType.ANALYSIS, "LRB/USP");
            check(b != null && b.getComment().contains("0x41") && b.getComment().contains("0x21"),
                    p + "bookmark at lrb_mixed lists LRB 0x41 0x21: " + (b == null ? null : b.getComment()));
            check(currentProgram.getBookmarkManager().getBookmark(toAddr(0x14A),
                    BookmarkType.ANALYSIS, "LRB/USP") == null,
                    p + "no bookmark at CAL lrb_keep (LRB restored)");
        }
        // references and decompiled C use the absolute addresses
        boolean ref235 = false;
        Instruction lb = getInstructionAt(toAddr(0x15A));
        if (lb != null) {
            for (Reference r : lb.getReferencesFrom()) {
                if (r.getToAddress().equals(data.getAddress(0x235))) ref235 = true;
            }
        }
        check(ref235, "LB A,off(35h) in lrb_sub references DATA:0235");
        createLabel(data.getAddress(0x235), "smoke_off_var", true, SourceType.USER_DEFINED);
        createLabel(data.getAddress(0x1A4), "smoke_usp_var", true, SourceType.USER_DEFINED);
        createLabel(data.getAddress(0x236), "smoke_off_var2", true, SourceType.USER_DEFINED);
        createLabel(data.getAddress(0x1A5), "smoke_usp_var2", true, SourceType.USER_DEFINED);
        Function f = getFunctionAt(toAddr(0x15A));
        String c = "(no function at 015A)";
        if (f != null) {
            DecompInterface d = new DecompInterface();
            try {
                d.openProgram(currentProgram);
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                c = r.getDecompiledFunction() == null ? r.getErrorMessage() : r.getDecompiledFunction().getC();
            } finally {
                d.dispose();
            }
        }
        check(c.contains("smoke_usp_var = smoke_off_var;") && c.contains("smoke_usp_var2 = smoke_off_var2;")
                && !c.contains("LRB") && !c.contains("USP"),
                "decompiled lrb_sub: names before and after CAL lrb_leaf, no LRB/USP: "
                + c.replaceAll("\\s+", " ").replaceAll("^.*\\{ ", "{ "));
    }

    // addresses (hex) of the global labels with this name and source
    private List<String> labelsNamed(String name, SourceType src) {
        List<String> at = new ArrayList<>();
        for (Symbol s : currentProgram.getSymbolTable().getGlobalSymbols(name)) {
            if (s.getSymbolType() == SymbolType.LABEL && s.getSource() == src) {
                at.add(String.format("%04x", s.getAddress().getOffset()));
            }
        }
        Collections.sort(at);
        return at;
    }

    private void importSymMovedName() throws Exception {
        AddressSpace data = currentProgram.getAddressFactory().getAddressSpace("DATA");
        String name = "smoke_moved";
        // an earlier import put the name at 0300; the user has a label of the same name at 0302
        createLabel(data.getAddress(0x300), name, true, SourceType.IMPORTED);
        createLabel(data.getAddress(0x302), name, true, SourceType.USER_DEFINED);
        File sym = File.createTempFile("smoke", ".sym");
        sym.deleteOnExit();
        Files.writeString(sym.toPath(), "RAM 0304 " + name + " ; moved here\n", StandardCharsets.UTF_8);
        for (int pass = 1; pass <= 2; pass++) {
            runScript("ImportSym.java", new String[] { sym.getPath() });
            Symbol at304 = getSymbolAt(data.getAddress(0x304));
            check(at304 != null && at304.getName().equals(name),
                    "ImportSym pass " + pass + ": DATA:0304 is " + name + ": " + at304);
            check(labelsNamed(name, SourceType.IMPORTED).equals(List.of("0304")),
                    "ImportSym pass " + pass + ": imported " + name + " only at 0304: "
                    + labelsNamed(name, SourceType.IMPORTED));
            check(labelsNamed(name, SourceType.USER_DEFINED).equals(List.of("0302")),
                    "ImportSym pass " + pass + ": user label " + name + " at 0302 kept: "
                    + labelsNamed(name, SourceType.USER_DEFINED));
        }
    }
}
