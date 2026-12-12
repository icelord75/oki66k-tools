// Carry a subroutine's return DD (word/byte mode) back to its call sites.
// Ghidra keeps the caller's DD after CAL/SCAL, but some 66K subroutines return
// in a fixed mode (P13: e.g. 0x452D returns with DD=0, 0x4AE8 with DD=1).
// Each called function is followed from its entry to its RTs, path by path
// (jumps, branches and tail-call J; RTI and BRK end a path), keeping the DD
// written on that path. An instruction writes DD when its SLEIGH constructor
// commits DD with globalset; a CAL/SCAL to a function of known class sets that
// mode or keeps it. A function that writes DD on every path and reaches all
// its RTs in one mode v returns in v (the same rule as dasm662 -c on). The
// code after each CAL/SCAL to it is disassembled with DD=v; a call site
// already decoded in the other mode, where DD=v gives other instructions
// before DD is set again, is cleared to the end of its basic block and
// decoded again. Each change gets a bookmark "DD after call".
// VCAL services are not followed: the language variant gives the mode after
// each VCAL (oki66911_p13.slaspec).
//
// Run after analysis: analyzeHeadless ... -postScript PropagateDD.java
// Part of oki66k-tools.
//@category OKI66K
import ghidra.app.plugin.processors.sleigh.SleighParserContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.SimpleBlockModel;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.ParserContext;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBufferImpl;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.util.*;

public class PropagateDD extends GhidraScript {
    private Register dd;

    private int ddAt(Address a) {
        Instruction i = getInstructionAt(a);
        RegisterValue v = (i != null) ? i.getRegisterValue(dd)
                : currentProgram.getProgramContext().getRegisterValue(dd, a);
        return (v != null && v.hasValue()) ? v.getUnsignedValue().intValue() : -1;
    }

    // classes of called functions: 0/1 = returns in that mode, PASS = never
    // writes DD, MIXED = depends on the path or cannot be followed
    private static final int PASS = 2, MIXED = -1, UNKNOWN = -2;
    private final Map<Address, Integer> cls = new HashMap<>();

    // Does the SLEIGH constructor of i commit DD for the next instruction
    // (globalset)? SleighParserContext.getContextCommits is package-private,
    // so it is called by reflection.
    private Method commits;

    private boolean writesDD(Instruction i) throws Exception {
        ParserContext pc = i.getInstructionContext().getParserContext();
        if (!(pc instanceof SleighParserContext)) return false;
        if (commits == null) {
            commits = SleighParserContext.class.getDeclaredMethod("getContextCommits");
            commits.setAccessible(true);
        }
        return ((Iterator<?>) commits.invoke(pc)).hasNext();
    }

    private boolean isCall(Instruction i) {
        String m = i.getMnemonicString();
        return m.equals("CAL") || m.equals("SCAL");
    }

    private int classOf(Address t) {
        Integer c = cls.get(t);
        return c == null ? UNKNOWN : c;
    }

    private int classify(Address entry) throws Exception {
        Set<Long> seen = new HashSet<>();
        Deque<Object[]> todo = new ArrayDeque<>();
        todo.push(new Object[] { entry, 2 });
        int v = -1;
        boolean pass = false;
        while (!todo.isEmpty()) {
            Object[] s = todo.pop();
            Address a = (Address) s[0];
            int d = (Integer) s[1];
            if (!seen.add(a.getOffset() * 3 + d)) continue;
            Instruction i = getInstructionAt(a);
            if (i == null) return MIXED;
            FlowType ft = i.getFlowType();
            if (isCall(i)) {
                Address[] fl = i.getFlows();
                if (fl.length != 1) return MIXED;
                int c = classOf(fl[0]);
                if (c == UNKNOWN || c == MIXED) return c;
                if (c != PASS) d = c;
            } else if (writesDD(i)) {
                if (i.getFallThrough() == null) return MIXED;
                d = ddAt(i.getFallThrough());
                if (d < 0) return MIXED;
            }
            if (i.getMnemonicString().equals("RT")) {
                if (d > 1) pass = true;
                else if (v >= 0 && v != d) return MIXED;
                else v = d;
                continue;
            }
            // RTI and BRK end the path: it does not return to the caller
            if (i.getMnemonicString().equals("RTI") || i.getMnemonicString().equals("BRK")) continue;
            // VCAL: the service is not followed (its mode comes from the
            // language variant: a DD commit, or none = the caller's mode)
            boolean vcal = i.getMnemonicString().startsWith("VCAL");   // VCAL_0 … VCAL_7
            Address[] fl = vcal || isCall(i) ? new Address[0] : i.getFlows();
            // J [reg] without known targets
            if (fl.length == 0 && i.getFallThrough() == null && (ft.isTerminal() || ft.isComputed()))
                return MIXED;
            if (i.getFallThrough() != null) todo.push(new Object[] { i.getFallThrough(), d });
            // jumps and branches; also a J that Ghidra marks as a tail call
            // (CALL_TERMINATOR): its target is followed like a jump
            for (Address t : fl) todo.push(new Object[] { t, d });
        }
        if (pass) return v >= 0 ? MIXED : PASS;
        return v >= 0 ? v : MIXED;
    }

    // classify every function called by CAL/SCAL, repeated until stable
    private void classifyAll() throws Exception {
        Set<Address> targets = new TreeSet<>();
        for (Instruction i : currentProgram.getListing().getInstructions(true))
            if (isCall(i) && i.getFlows().length == 1) targets.add(i.getFlows()[0]);
        cls.clear();
        for (int round = 0; round < 64; round++) {
            boolean changed = false;
            for (Address t : targets) {
                int c = classify(t);
                if (c != classOf(t)) { cls.put(t, c); changed = true; }
            }
            if (!changed) break;
        }
    }

    // would the bytes of i decode to another instruction with DD=v?
    private boolean decodesDifferently(Instruction i, int v) {
        try {
            ProcessorContextImpl ctx = new ProcessorContextImpl(currentProgram.getLanguage());
            ctx.setRegisterValue(i.getRegisterValue(currentProgram.getProgramContext().getBaseContextRegister()));
            ctx.setValue(dd, BigInteger.valueOf(v));
            InstructionPrototype p = currentProgram.getLanguage().parse(
                    new MemoryBufferImpl(currentProgram.getMemory(), i.getAddress()), ctx, false);
            return p.getLength() != i.getLength() || !p.equals(i.getPrototype());
        } catch (Exception e) {
            return true;                        // not decodable with DD=v
        }
    }

    // Walk the straight-line code from ft (until a flow change or an
    // instruction whose stored DD differs from its predecessor's, i.e. a DD
    // write): does any of it decode differently with DD=v?
    private boolean runDecodesDifferently(Address ft, int v) {
        Instruction i = getInstructionAt(ft);
        int stored = ddAt(ft);
        for (int n = 0; i != null && n < 64; n++) {
            if (ddAt(i.getAddress()) != stored) return false;     // DD was set again
            if (decodesDifferently(i, v)) return true;
            if (i.getFlowType().isJump() || i.getFlowType().isTerminal() || i.getFallThrough() == null) return false;
            i = getInstructionAt(i.getFallThrough());
        }
        return false;
    }

    // clear the basic block at ft, drop its stored DD values, decode it again
    // with DD=v
    private boolean redecode(Address ft, int v) throws Exception {
        CodeBlock b = new SimpleBlockModel(currentProgram).getFirstCodeBlockContaining(ft, monitor);
        if (b == null) return false;
        Address end = b.getMaxAddress();
        clearListing(ft, end);
        currentProgram.getProgramContext().remove(ft, end, dd);
        currentProgram.getProgramContext().setValue(dd, ft, ft, BigInteger.valueOf(v));
        return disassemble(ft) && getInstructionAt(ft) != null;
    }

    public void run() throws Exception {
        dd = currentProgram.getRegister("DD");
        int fixed = 0, redone = 0, failed = 0;
        for (int pass = 1; pass <= 5; pass++) {
            int changed = 0;
            classifyAll();
            for (Map.Entry<Address, Integer> e : cls.entrySet()) {
                int v = e.getValue();
                if (v != 0 && v != 1) continue;
                Function f = getFunctionAt(e.getKey());
                String name = f != null ? f.getName() : e.getKey().toString();
                for (Reference r : getReferencesTo(e.getKey())) {
                    if (!r.getReferenceType().isCall()) continue;
                    Instruction call = getInstructionAt(r.getFromAddress());
                    if (call == null || !isCall(call)) continue;
                    Address ft = call.getFallThrough();
                    if (ft == null) continue;
                    Instruction next = getInstructionAt(ft);
                    if (next == null) {
                        currentProgram.getProgramContext().setValue(dd, ft, ft, BigInteger.valueOf(v));
                        if (disassemble(ft)) {
                            println(String.format("%s: after CAL %s, DD=%d", ft, name, v));
                            createBookmark(ft, "DD after call", String.format(
                                    "%s returns with DD=%d: disassembled", name, v));
                            fixed++;
                            changed++;
                        }
                    } else if (ddAt(ft) != v && runDecodesDifferently(ft, v)) {
                        if (redecode(ft, v)) {
                            println(String.format("%s: after CAL %s, re-decoded with DD=%d", ft, name, v));
                            createBookmark(ft, "DD after call", String.format(
                                    "%s returns with DD=%d: re-decoded", name, v));
                            redone++;
                            changed++;
                        } else {
                            println(String.format("%s: %s returns DD=%d, could not re-decode", ft, name, v));
                            createBookmark(ft, "DD after call", String.format(
                                    "%s returns with DD=%d: re-decoding failed, check by hand", name, v));
                            failed++;
                        }
                    }
                }
            }
            if (changed == 0) break;
            analyzeChanges(currentProgram);
        }
        int n = 0;
        StringBuilder list = new StringBuilder();
        for (Map.Entry<Address, Integer> e : cls.entrySet())
            if (e.getValue() == 0 || e.getValue() == 1) {
                n++;
                list.append(String.format(" %s=%d", e.getKey(), e.getValue()));
            }
        println("PropagateDD: return modes:" + list);
        println("PropagateDD: " + n + " subroutines return in a fixed mode; call sites disassembled " + fixed + ", re-decoded " + redone
                + ", failed " + failed);
    }
}
