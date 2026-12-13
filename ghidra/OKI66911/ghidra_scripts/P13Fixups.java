// Honda P13 specific clean-up after auto-analysis.
//
// Serial-port parameter dispatcher (P13.sym: ser_param, 0x4BF4): parameter n
// (0..0x7F) has a pointer at 0x6ACF+2n and a type byte at 0x6BCF+n; only type
// 0 is a subroutine reached through J [DP] at 0x4C0B (1 = RAM address,
// 2 = ROM address, 0xFF = none). Ghidra's switch recovery takes all 128
// pointers as jump targets and disassembles map data and the 0xFF fill. This
// script, run before analysis, gives J [DP] its 9 real targets and types the
// two tables as plain data and writes a switch override for the decompiler,
// so neither the switch analyzer nor the decompiler has to guess. It
// checks the dispatcher bytes first and does nothing on another layout.
//
// Warm start (wake-up from standby with RAM kept): 0x08F0 redoes an
// interrupted DTC write with CAL dtc_store; CAL dtc_freeze_frame before the
// code sets USP (MOV USP,#300h at 0x093F). The pointer registers live in RAM
// (set 0 at 0x80-0x87 after MOVB PSWL,#0 at 0x0826) and the RAM test at
// 0x0891 restores every word, so USP is what the main code left there: 0x180
// (0x0B7D, 0x10AA; 0x280 only inside backup_reset/dtc_clear). dtc_freeze_frame
// reads (-0x1F)[USP] = 0x161. The code cannot show this, so the script gives
// PropagateLRB a seed "08F0:USP=0180" (program option OKI66K / PropagateLRB
// seeds) and a comment at 0x08F0, after checking the bytes there.
//
// Run: analyzeHeadless ... -preScript SeedVectors.java -preScript P13Fixups.java
// Part of oki66k-tools.
//@category OKI66K
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import java.util.*;

public class P13Fixups extends GhidraScript {
    private static final long JUMP = 0x4C0B, PTRS = 0x6ACF, TYPES = 0x6BCF;
    private static final int COUNT = 128;
    // LC A,6ACFh[ACC]; MOV DP,A; LCB A,6BCFh[X1]; CMPB A,#0; JNE +2; J [DP]
    private static final String SIG = "b506a9cf6a5290abcf6bc600ce029222";

    private static final long WARM = 0x08F0;
    private static final String WARM_SIG = "326d4532174b";   // CAL 456Dh; CAL 4B17h
    private static final String WARM_SEED = "08F0:USP=0180";

    public void run() throws Exception {
        warmStartSeed();
        serialDispatcher();
    }

    private String hex(long at, int n) throws Exception {
        StringBuilder b = new StringBuilder();
        for (byte x : getBytes(toAddr(at), n)) b.append(String.format("%02x", x & 0xff));
        return b.toString();
    }

    private void warmStartSeed() throws Exception {
        if (!hex(WARM, 6).equals(WARM_SIG)) {
            println("P13Fixups: warm start calls not found at 0x08F0, no USP seed");
            return;
        }
        currentProgram.getOptions("OKI66K").setString("PropagateLRB seeds", WARM_SEED);
        setPreComment(toAddr(WARM), "P13Fixups: USP = 0x180 assumed here (seed for PropagateLRB): "
                + "warm start, USP is pr0_USP (0x86) kept in RAM from the main code");
        println("P13Fixups: warm start: USP seed " + WARM_SEED);
    }

    private void serialDispatcher() throws Exception {
        StringBuilder sig = new StringBuilder();
        for (byte b : getBytes(toAddr(0x4BFD), 16)) sig.append(String.format("%02x", b & 0xff));
        if (!sig.toString().equals(SIG)) {
            println("P13Fixups: serial dispatcher not found at 0x4BFD, nothing done");
            return;
        }
        Set<Address> code = new TreeSet<>();
        for (int n = 0; n < COUNT; n++) {
            if ((getByte(toAddr(TYPES + n)) & 0xff) != 0) continue;
            long p = (getByte(toAddr(PTRS + 2 * n)) & 0xff) | ((getByte(toAddr(PTRS + 2 * n + 1)) & 0xff) << 8);
            code.add(toAddr(p));
        }
        // Run before analysis, so the switch analyzer finds the targets already
        // known; any other target it still adds is dropped (and reported).
        Address jump = toAddr(JUMP);
        if (getInstructionAt(jump) == null) disassemble(toAddr(0x4BF4));
        int dropped = 0;
        for (Reference r : getReferencesFrom(jump)) {
            if (!code.contains(r.getToAddress())) { removeReference(r); dropped++; }
        }
        // tables as data, the real targets as functions
        clearListing(toAddr(PTRS), toAddr(TYPES + COUNT - 1));
        createData(toAddr(PTRS), new ArrayDataType(WordDataType.dataType, COUNT, 2));  // not pointers: types 1/2 are data addresses
        createData(toAddr(TYPES), new ArrayDataType(ByteDataType.dataType, COUNT, 1));
        if (getSymbolAt(toAddr(PTRS)) == null) createLabel(toAddr(PTRS), "tbl_ser_param_ptr", true, SourceType.ANALYSIS);
        if (getSymbolAt(toAddr(TYPES)) == null) createLabel(toAddr(TYPES), "tbl_ser_param_type", true, SourceType.ANALYSIS);
        for (Address a : code) {
            disassemble(a);
            if (getFunctionAt(a) == null) createFunction(a, null);
            currentProgram.getReferenceManager().addMemoryReference(toAddr(JUMP), a,
                    RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, 0);
        }
        // the decompiler recovers switches on its own: give it the targets
        Function f = getFunctionContaining(jump);
        if (f == null) f = createFunction(toAddr(0x4BF4), null);
        if (f != null) new JumpTable(jump, new ArrayList<>(code), true, 0).writeOverride(f);
        println(String.format("P13Fixups: serial dispatcher: %d subroutines, %d other targets dropped%s",
                code.size(), dropped, f == null ? ", no function for the switch override" : ""));
    }
}
