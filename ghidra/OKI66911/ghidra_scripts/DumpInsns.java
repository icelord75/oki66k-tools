// Write every instruction as "ADDR LEN DD MNEMONIC" (hex address, decimal
// length, DD context 0/1) for tools/compare_dasm.py.
// Run: analyzeHeadless ... -postScript DumpInsns.java out.txt
// Part of oki66k-tools.
//@category OKI66K
import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import java.io.File;
import java.io.PrintWriter;

public class DumpInsns extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args.length > 0 ? args[0] : "ghidra_insns.txt");
        Register dd = currentProgram.getRegister("DD");
        int n = 0;
        try (PrintWriter w = new PrintWriter(out, "UTF-8")) {
            for (Instruction i : currentProgram.getListing().getInstructions(true)) {
                RegisterValue v = i.getRegisterValue(dd);
                String d = (v != null && v.hasValue()) ? v.getUnsignedValue().toString() : "?";
                w.printf("%04X %d %s %s%n", i.getAddress().getOffset(), i.getLength(), d,
                        i.getMnemonicString());
                n++;
            }
        }
        println("DumpInsns: " + n + " instructions -> " + out);
    }
}
