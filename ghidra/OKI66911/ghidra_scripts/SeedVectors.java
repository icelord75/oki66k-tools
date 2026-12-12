// Seed disassembly from the OKI 66K vector table and name the handlers.
// 0x00-0x27 hold 20 reset/interrupt vectors, 0x28-0x37 the VCAL 0-7 table.
// Handler names come from the vec_* symbols of the processor spec:
// vec_CRANK -> isr_CRANK, vec_VCAL1 -> vcal_1. A handler that several vectors
// share (an "unused interrupt" stub) is named isr_shared; a VCAL service
// reached by several VCAL numbers is named after the lowest one.
// Only default names (FUN_...) are replaced, so user names survive a re-run.
//
// Run: analyzeHeadless <proj> <name> -import rom.bin
//        -processor OKI:66911:LE:16:p13 -preScript SeedVectors.java
// Part of oki66k-tools; idea from VIRUXE/ghidra-oki66207 (public domain).
//@category OKI66K
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import java.util.*;

public class SeedVectors extends GhidraScript {
    public void run() throws Exception {
        Map<Long, List<String>> targets = new TreeMap<>();
        for (long v = 0; v < 0x38; v += 2) {
            Address va = toAddr(v);
            if (!currentProgram.getMemory().contains(va.add(1))) continue;
            long target = (getByte(va) & 0xff) | ((getByte(va.add(1)) & 0xff) << 8);
            Address ta = toAddr(target);
            if (target < 0x38 || !currentProgram.getMemory().contains(ta)) continue;
            if (getDataAt(va) == null) {
                try {
                    createData(va, PointerDataType.dataType);   // shows the target
                } catch (Exception e) {
                    println("vector " + va + ": " + e.getMessage());
                }
            }
            Symbol s = getSymbolAt(va);
            String vec = (s != null && s.getName().startsWith("vec_"))
                    ? s.getName().substring(4) : String.format("%02X", v);
            targets.computeIfAbsent(target, k -> new ArrayList<>()).add(vec);
        }
        int seeded = 0;
        for (Map.Entry<Long, List<String>> e : targets.entrySet()) {
            Address a = toAddr(e.getKey());
            disassemble(a);
            Function f = getFunctionAt(a);
            if (f == null) f = createFunction(a, null);
            if (f == null) continue;
            seeded++;
            List<String> vecs = e.getValue();
            List<String> irq = new ArrayList<>(), vcal = new ArrayList<>();
            for (String v : vecs) (v.startsWith("VCAL") ? vcal : irq).add(v);
            String name;
            if (irq.size() > 1) name = "isr_shared";
            else if (!vcal.isEmpty()) name = "vcal_" + vcal.get(0).substring(4);
            else name = "isr_" + irq.get(0);
            if (f.getSymbol().getSource() == SourceType.DEFAULT) {
                f.setName(name, SourceType.ANALYSIS);
            }
            if (vecs.size() > 1) {
                setPlateComment(a, "shared by vectors: " + String.join(", ", vecs));
            }
        }
        println("seeded " + seeded + " vector entry points");
    }
}
