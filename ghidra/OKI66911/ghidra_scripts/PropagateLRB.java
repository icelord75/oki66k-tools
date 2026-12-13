// Give LRB and USP known values, so the decompiler resolves off() and [USP].
// off(n) is ((LRB >> 5) << 8) | n and n[USP] is USP + n. Ghidra does not
// know LRB or USP inside a subroutine: the task or interrupt code sets them
// and then calls it. The decompiler then prints
// *(byte *)((in_LRB >> 5) << 8 | 0x35) instead of r_xxx (0x235).
//
// This script follows the code as Ghidra has disassembled it, from every
// instruction that nothing flows to (vectors, unreferenced code: LRB and USP
// unknown there), along fall-throughs, jumps, branches and calls. An
// instruction that writes LRB or USP gives a constant when its p-code
// computes one from constants (MOV LRB,#n; CLR; ADD USP,#n with USP known),
// otherwise the value becomes unknown. A subroutine starts with the value
// of all its call sites when they agree; when they differ, it gets none.
// After a CAL/SCAL/VCAL the caller continues with the value the subroutine
// returns with: each called subroutine is followed from its entry to its RTs
// (PUSHS LRB ... POPS LRB restores the caller's LRB; tail jumps into other
// subroutines are followed through their summaries), and it keeps the
// caller's value, returns a constant, or either of the two (then the value
// stays known only when the caller's value is that constant).
//
// Two LRB values with the same off() page (LRB >> 5) count as one: the
// module keeps r0..r7/er0..er3 as registers of their own, so in Ghidra the
// low 5 bits of LRB matter only to code that reads LRB as a number (in P13
// only the self-tests at 0x07CA-0x07EA and 0x0E71-0x0E7F, where LRB is
// exact). Such a merge gives page << 5 (P13: 0x0738 is reached with LRB 0x20
// and 0x21 and gets 0x20) and is bookmarked.
//
// Seeds: program option OKI66K / "PropagateLRB seeds" (written by a
// ROM-specific script, e.g. P13Fixups) gives values that the code does not
// show, as "ADDR:REG=VALUE" items in hex, separated by ';', e.g.
// "08F0:USP=0180". The value is set on entry to that instruction, whatever
// flows into it. Seeds act on the whole-program propagation, not inside
// subroutine summaries.
//
// The values are written as register values (Set Register Values) on every
// instruction where they are known; the decompiler takes them at the entry
// of each function. The compiler spec lists LRB and USP as kept by calls.
// Earlier LRB/USP values in the code space are removed first: this script
// owns them. Bookmarks (Analysis, "LRB/USP"):
//   - a call site after which LRB or USP differ from before the call (the
//     decompiler assumes calls keep them: check the C after such calls);
//   - a subroutine called with different values (none set; listed);
//   - an instruction where LRB values with the same page were merged;
//   - a jump with no known targets (J [ACC] of an unknown table) inside a
//     called subroutine: that path is not followed, and the subroutine is
//     assumed to keep LRB/USP there, as for an unknown callee.
// Then Ghidra's constant reference analysis runs again on the code with new
// values, so the listing gets references to the resolved addresses.
//
// Run after analysis and PropagateDD:
//   analyzeHeadless ... -postScript PropagateDD.java -postScript PropagateLRB.java
// Part of oki66k-tools.
//@category OKI66K
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import java.math.BigInteger;
import java.util.*;

public class PropagateLRB extends GhidraScript {
    // abstract values: 0..0xFFFF = constant
    private static final int TOP = -1;      // not reached (yet)
    private static final int VARIES = -2;   // not known / differs
    private static final int ENTRY = -3;    // summaries: the caller's value

    private static final String[] NAMES = { "LRB", "USP" };
    private static final String CATEGORY = "LRB/USP";
    private Register[] regs;

    // k = 0 (LRB): constants with the same off() page meet as page << 5
    private static int meet(int k, int a, int b) {
        if (a == TOP) return b;
        if (b == TOP || a == b) return a;
        if (k == 0 && a >= 0 && b >= 0 && (a >> 5) == (b >> 5)) return a & ~0x1F;
        return VARIES;
    }

    private static String show(int v) {
        return v >= 0 ? String.format("0x%X", v) : v == ENTRY ? "caller's" : v == TOP ? "-" : "?";
    }

    private int regIndex(Varnode v) {
        if (!v.isRegister()) return -1;
        for (int k = 0; k < regs.length; k++)
            if (v.getOffset() == regs[k].getOffset() && v.getSize() == regs[k].getMinimumByteSize()) return k;
        return -1;
    }

    // does v overlap LRB or USP without being exactly one of them?
    private boolean partialWrite(Varnode v) {
        if (v == null || !v.isRegister() || regIndex(v) >= 0) return false;
        for (Register r : regs) {
            long a = r.getOffset(), b = a + r.getMinimumByteSize();
            if (v.getOffset() < b && v.getOffset() + v.getSize() > a) return true;
        }
        return false;
    }

    // Apply instruction i to state s (values of LRB, USP): evaluate its p-code
    // with constants, LRB/USP and temporaries; any other input is unknown.
    // Returns a mask of the registers written: 1 = LRB, 2 = USP.
    private int transfer(Instruction i, int[] s) {
        int wrote = 0;
        Map<Long, Long> uniq = new HashMap<>();
        for (PcodeOp op : i.getPcode()) {
            Varnode out = op.getOutput();
            if (out == null) continue;
            Long val = eval(op, s, uniq);
            if (out.isUnique()) {
                if (val != null) uniq.put(out.getOffset(), val); else uniq.remove(out.getOffset());
                continue;
            }
            int k = regIndex(out);
            if (k >= 0) {
                wrote |= 1 << k;
                if (val != null) s[k] = (int) (val & 0xFFFF);
                else if (op.getOpcode() == PcodeOp.COPY && regIndex(op.getInput(0)) >= 0)
                    s[k] = s[regIndex(op.getInput(0))];        // MOV LRB,USP: may be ENTRY
                else s[k] = VARIES;
            } else if (partialWrite(out)) {
                for (int r = 0; r < regs.length; r++) {
                    long a = regs[r].getOffset(), b = a + regs[r].getMinimumByteSize();
                    if (out.getOffset() < b && out.getOffset() + out.getSize() > a) {
                        s[r] = VARIES;
                        wrote |= 1 << r;
                    }
                }
            }
        }
        return wrote;
    }

    private Long input(Varnode v, int[] s, Map<Long, Long> uniq) {
        if (v.isConstant()) return v.getOffset();
        if (v.isUnique()) return uniq.get(v.getOffset());
        int k = regIndex(v);
        if (k >= 0 && s[k] >= 0) return (long) s[k];
        return null;
    }

    private Long eval(PcodeOp op, int[] s, Map<Long, Long> uniq) {
        int n = op.getNumInputs();
        Long a = n > 0 ? input(op.getInput(0), s, uniq) : null;
        Long b = n > 1 ? input(op.getInput(1), s, uniq) : null;
        long mask = op.getOutput().getSize() >= 8 ? -1L : (1L << (8 * op.getOutput().getSize())) - 1;
        Long r = null;
        switch (op.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.INT_ZEXT: r = a; break;
            case PcodeOp.INT_ADD: if (a != null && b != null) r = a + b; break;
            case PcodeOp.INT_SUB: if (a != null && b != null) r = a - b; break;
            case PcodeOp.INT_AND: if (a != null && b != null) r = a & b; break;
            case PcodeOp.INT_OR: if (a != null && b != null) r = a | b; break;
            case PcodeOp.INT_XOR: if (a != null && b != null) r = a ^ b; break;
            case PcodeOp.INT_LEFT: if (a != null && b != null) r = a << b; break;
            case PcodeOp.INT_RIGHT: if (a != null && b != null) r = a >>> b; break;
            default: break;
        }
        return r == null ? null : r & mask;
    }

    private boolean is(Instruction i, String mnem) {
        return i.getMnemonicString().equals(mnem);
    }

    // ---- subroutine summaries: value of LRB/USP at its RTs ----
    // A value inside a subroutine, relative to its caller, is a pair per
    // register {keep, v}: the caller's value (if keep = 1) or v (TOP = no
    // other value). {1, TOP} = the caller's value, {0, c} = the constant c,
    // {1, c} = the caller's value or c (P13: a task sets USP to 0x180 on one
    // path and leaves it on another), v = VARIES = not known. A summary is
    // the union of the pairs at all RTs of the subroutine; no RT reached
    // (yet) = {0, TOP}, taken as "keeps" at its call sites.
    private final Map<Address, int[]> sum = new HashMap<>();
    private final Set<Address> unresolved = new TreeSet<>();   // jumps with no known targets
    private static final int MAX_STEPS = 200000;
    private static final int[] KEEP = { 1, TOP, 1, TOP }, NONE = { 0, TOP, 0, TOP },
            UNKNOWN = { 0, VARIES, 0, VARIES };

    private int[] summaryOf(Address entry) {
        int[] r = sum.get(entry);
        return r != null ? r : NONE;
    }

    private static boolean returns(int[] f) {
        return f[0] == 1 || f[1] != TOP;
    }

    // union of two pair states
    private static int[] union(int[] a, int[] b) {
        return new int[] { a[0] | b[0], meet(0, a[1], b[1]), a[2] | b[2], meet(1, a[3], b[3]) };
    }

    // state after a call to the targets, from the state s before it (pairs)
    private int[] pairAfterCall(Address[] targets, int[] s) {
        if (targets.length == 0) return s.clone();     // unknown callee: kept (as in the cspec)
        int[] r = null;
        for (Address t : targets) {
            int[] f = summaryOf(t);
            if (!returns(f)) f = KEEP;
            int[] a = new int[4];
            for (int k = 0; k < 2; k++) {
                a[2 * k] = f[2 * k] & s[2 * k];
                a[2 * k + 1] = meet(k, f[2 * k] == 1 ? s[2 * k + 1] : TOP, f[2 * k + 1]);
            }
            r = r == null ? a : union(r, a);
        }
        return r;
    }

    // the same for concrete values (whole-program propagation)
    private int[] afterCall(Address[] targets, int[] s) {
        int[] p = pairAfterCall(targets, new int[] { 0, s[0], 0, s[1] });
        return new int[] { p[1], p[3] };
    }

    // apply instruction i to a pair state
    private void pairTransfer(Instruction i, int[] p) {
        int[] s = new int[2];
        for (int k = 0; k < 2; k++)
            s[k] = p[2 * k] == 0 ? p[2 * k + 1] : p[2 * k + 1] == TOP ? ENTRY : VARIES;
        int w = transfer(i, s);
        for (int k = 0; k < 2; k++) {
            if ((w & (1 << k)) == 0) continue;
            p[2 * k] = s[k] == ENTRY ? 1 : 0;
            p[2 * k + 1] = s[k] == ENTRY ? TOP : s[k];
        }
    }

    private static final class Path {
        final Address at; final int[] s; final List<int[]> stack;
        Path(Address at, int[] s, List<int[]> stack) { this.at = at; this.s = s; this.stack = stack; }
        String key() {
            StringBuilder b = new StringBuilder(at.toString()).append(Arrays.toString(s));
            for (int[] t : stack) b.append(Arrays.toString(t));
            return b.toString();
        }
    }

    // follow one subroutine from its entry to its RTs, path by path
    private int[] summarize(Address entry) {
        int[] res = NONE.clone();
        Set<String> seen = new HashSet<>();
        Deque<Path> todo = new ArrayDeque<>();
        todo.push(new Path(entry, KEEP.clone(), new ArrayList<>()));
        int steps = 0;
        while (!todo.isEmpty()) {
            if (++steps > MAX_STEPS) return UNKNOWN.clone();
            Path p = todo.pop();
            if (!seen.add(p.key())) continue;
            Instruction i = getInstructionAt(p.at);
            if (i == null) return UNKNOWN.clone();
            int[] s = p.s.clone();
            List<int[]> st = new ArrayList<>(p.stack);
            // the system stack, for PUSHS LRB ... POPS LRB: a token is the
            // pushed LRB pair, or {0, VARIES} for anything else pushed
            pairTransfer(i, s);
            if (is(i, "PUSHS_LRB") || is(i, "PUSHS_A")) {
                if (st.size() >= 8) return UNKNOWN.clone();
                st.add(is(i, "PUSHS_LRB") ? new int[] { p.s[0], p.s[1] } : new int[] { 0, VARIES });
            } else if (is(i, "POPS_LRB")) {
                int[] t = st.isEmpty() ? new int[] { 0, VARIES } : st.remove(st.size() - 1);
                s[0] = t[0];
                s[1] = t[1];
            } else if (is(i, "POPS_A")) {
                if (!st.isEmpty()) st.remove(st.size() - 1);
            }
            if (is(i, "RT")) {
                res = union(res, s);
                continue;
            }
            if (is(i, "RTI") || is(i, "BRK")) continue;  // does not return to the caller
            FlowType ft = i.getFlowType();
            Address[] fl = i.getFlows();
            Address next = i.getFallThrough();
            if (ft.isCall()) {
                boolean back = fl.length == 0;           // unknown callee: assumed to return
                for (Address t : fl) back |= returns(summaryOf(t));
                if (next == null && fl.length == 0) unresolved.add(i.getAddress());
                else if (next == null && back) res = union(res, pairAfterCall(fl, s));  // tail call
                else if (back) todo.push(new Path(next, pairAfterCall(fl, s), st));
                continue;
            }
            // J [reg] with no known targets: where it goes is not known, so
            // this path is not followed; as for calls, the subroutine is
            // assumed to keep LRB/USP there (the decompiler assumes the same)
            if (fl.length == 0 && next == null) { unresolved.add(i.getAddress()); continue; }
            if (next != null) todo.push(new Path(next, s, st));
            for (Address t : fl) todo.push(new Path(t, s.clone(), st));
        }
        return res;
    }

    private void summarizeAll(Set<Address> callees) {
        sum.clear();
        unresolved.clear();
        for (int round = 0; round < 64; round++) {
            boolean changed = false;
            for (Address t : callees) {
                int[] r = summarize(t);
                if (!Arrays.equals(r, summaryOf(t))) { sum.put(t, r); changed = true; }
            }
            if (!changed) return;
        }
    }

    // ---- whole-program propagation ----
    public void run() throws Exception {
        regs = new Register[] { currentProgram.getRegister("LRB"), currentProgram.getRegister("USP") };
        Listing listing = currentProgram.getListing();

        // called subroutines, and instructions that something flows to
        Set<Address> callees = new TreeSet<>();
        Set<Address> reached = new HashSet<>();
        for (Instruction i : listing.getInstructions(true)) {
            for (Address t : i.getFlows()) {
                reached.add(t);
                if (i.getFlowType().isCall()) callees.add(t);
            }
            if (i.getFallThrough() != null) reached.add(i.getFallThrough());
        }
        summarizeAll(callees);
        Map<Address, int[]> seeds = readSeeds();

        Map<Address, int[]> state = new HashMap<>();
        Set<Address> merged = new TreeSet<>();
        Deque<Address> work = new ArrayDeque<>();
        for (Instruction i : listing.getInstructions(true)) {
            if (!reached.contains(i.getAddress())) {
                state.put(i.getAddress(), seeded(seeds, i.getAddress(), new int[] { VARIES, VARIES }));
                work.add(i.getAddress());
            }
        }
        while (!work.isEmpty()) {
            monitor.checkCancelled();
            Address a = work.poll();
            Instruction i = getInstructionAt(a);
            if (i == null) continue;
            int[] in = state.get(a);
            int[] s = in.clone();
            transfer(i, s);
            Address[] fl = i.getFlows();
            Address next = i.getFallThrough();
            List<Address> to = new ArrayList<>();
            List<int[]> with = new ArrayList<>();
            for (Address t : fl) { to.add(t); with.add(s); }      // jump target or callee entry
            if (next != null) { to.add(next); with.add(i.getFlowType().isCall() ? afterCall(fl, s) : s); }
            for (int n = 0; n < to.size(); n++) {
                if (getInstructionAt(to.get(n)) == null) continue;
                int[] old = state.get(to.get(n));
                int[] nv = with.get(n).clone();
                if (old != null) {
                    if (old[0] >= 0 && nv[0] >= 0 && old[0] != nv[0]) merged.add(to.get(n));
                    for (int k = 0; k < 2; k++) nv[k] = meet(k, old[k], nv[k]);
                }
                seeded(seeds, to.get(n), nv);
                if (old == null || !Arrays.equals(old, nv)) {
                    state.put(to.get(n), nv);
                    work.add(to.get(n));
                }
            }
        }
        // write the values: drop the old ones in the code space first
        ProgramContext ctx = currentProgram.getProgramContext();
        AddressSpace code = currentProgram.getAddressFactory().getDefaultAddressSpace();
        for (AddressRange r : currentProgram.getMemory().getAddressRanges())
            if (r.getAddressSpace().equals(code))
                for (Register reg : regs) ctx.remove(r.getMinAddress(), r.getMaxAddress(), reg);
        int[] ranges = new int[2], known = new int[2];
        int total = 0;
        for (int k = 0; k < 2; k++) {
            Address start = null, end = null;
            int cur = TOP;
            for (Instruction i : listing.getInstructions(true)) {
                int[] st = state.get(i.getAddress());
                int v = st == null ? TOP : st[k];
                if (k == 0) total++;
                if (v >= 0) known[k]++;
                boolean joins = start != null && v == cur && i.getMinAddress().previous() != null
                        && i.getMinAddress().previous().equals(end);
                if (joins) { end = i.getMaxAddress(); continue; }
                if (start != null) { ctx.setValue(regs[k], start, end, BigInteger.valueOf(cur)); ranges[k]++; }
                start = v >= 0 ? i.getMinAddress() : null;
                end = v >= 0 ? i.getMaxAddress() : null;
                cur = v;
            }
            if (start != null) { ctx.setValue(regs[k], start, end, BigInteger.valueOf(cur)); ranges[k]++; }
        }

        // bookmarks: calls that change LRB/USP, subroutines called with different values
        BookmarkManager bm = currentProgram.getBookmarkManager();
        bm.removeBookmarks(BookmarkType.ANALYSIS, CATEGORY, monitor);
        Map<Address, List<TreeSet<Integer>>> callVals = new TreeMap<>();
        int changing = 0;
        for (Instruction i : listing.getInstructions(true)) {
            if (!i.getFlowType().isCall()) continue;
            int[] st = state.get(i.getAddress());
            if (st == null) continue;
            for (Address t : i.getFlows()) {
                List<TreeSet<Integer>> v = callVals.computeIfAbsent(t,
                        x -> List.of(new TreeSet<Integer>(), new TreeSet<Integer>()));
                for (int k = 0; k < 2; k++) v.get(k).add(st[k]);
            }
            if (i.getFallThrough() == null || i.getFlows().length == 0) continue;
            int[] after = afterCall(i.getFlows(), st);
            StringBuilder msg = new StringBuilder();
            for (int k = 0; k < 2; k++)
                if (after[k] != st[k] && !(after[k] == VARIES && st[k] == VARIES))
                    msg.append(String.format(" %s %s -> %s", NAMES[k], show(st[k]), show(after[k])));
            if (msg.length() > 0) {
                StringBuilder to = new StringBuilder();
                for (Address t : i.getFlows()) to.append(to.length() == 0 ? "" : ", ").append(t);
                bm.setBookmark(i.getAddress(), BookmarkType.ANALYSIS, CATEGORY,
                        "call to " + to + " changes" + msg + " (decompiler assumes kept)");
                changing++;
            }
        }
        int conflicts = 0;
        for (Map.Entry<Address, List<TreeSet<Integer>>> e : callVals.entrySet()) {
            StringBuilder msg = new StringBuilder();
            for (int k = 0; k < 2; k++) {
                TreeSet<Integer> v = e.getValue().get(k);
                v.remove(TOP);
                if (k == 0 && v.size() > 1 && v.first() >= 0 && (v.first() >> 5) == (v.last() >> 5)) continue;
                if (v.size() > 1) {
                    msg.append(" ").append(NAMES[k]);
                    for (int x : v) msg.append(" ").append(show(x));
                }
            }
            if (msg.length() > 0 && getInstructionAt(e.getKey()) != null) {
                bm.setBookmark(e.getKey(), BookmarkType.ANALYSIS, CATEGORY, "called with different values:" + msg);
                conflicts++;
            }
        }
        int pageMerges = 0;
        for (Address m : merged) {
            int[] st = state.get(m);
            if (st == null || st[0] < 0) continue;
            bm.setBookmark(m, BookmarkType.ANALYSIS, CATEGORY, String.format(
                    "LRB merged by page: paths with LRB 0x%02X-0x%02X, set 0x%X", st[0], st[0] | 0x1F, st[0]));
            pageMerges++;
        }
        int seedCount = 0;
        for (Map.Entry<Address, int[]> e : seeds.entrySet()) {
            StringBuilder msg = new StringBuilder("seed:");
            for (int k = 0; k < 2; k++)
                if (e.getValue()[k] != TOP) { msg.append(String.format(" %s = 0x%X", NAMES[k], e.getValue()[k])); seedCount++; }
            bm.setBookmark(e.getKey(), BookmarkType.ANALYSIS, CATEGORY, msg.toString());
        }
        for (Address j : unresolved)
            bm.setBookmark(j, BookmarkType.ANALYSIS, CATEGORY,
                    "jump with no known targets: the subroutine is assumed to keep LRB/USP");

        // constant references for the code that now has values
        AddressSet withValues = new AddressSet();
        for (Register reg : regs)
            for (AddressRange r : ctx.getRegisterValueAddressRanges(reg)) withValues.add(r);
        String refs = "";
        AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Analyzer cp = mgr.getAnalyzer("Basic Constant Reference Analyzer");
        if (cp != null && !withValues.isEmpty()) {
            long refsBefore = countRefs();
            mgr.scheduleOneTimeAnalysis(cp, withValues);
            mgr.startAnalysis(monitor);
            refs = String.format(", %d references added", countRefs() - refsBefore);
        }

        int[] ret = new int[3];
        for (Address t : callees) {
            int[] f = summaryOf(t);
            ret[f[1] == TOP ? 0 : f[0] == 0 && f[1] >= 0 ? 1 : 2]++;
        }
        println(String.format("PropagateLRB: %d instructions, LRB known at %d (%d ranges), USP at %d (%d ranges)",
                total, known[0], ranges[0], known[1], ranges[1]));
        println(String.format("PropagateLRB: %d called: LRB kept by %d, set to a constant by %d, other %d;"
                + " %d call sites change LRB/USP, %d subroutines called with different values,"
                + " %d jumps with no known targets, %d LRB page merges, %d seeds%s",
                callees.size(), ret[0], ret[1], ret[2], changing, conflicts, unresolved.size(),
                pageMerges, seedCount, refs));
    }

    // seeds from the program option: address -> {LRB, USP} (TOP = not seeded)
    static final String SEED_OPTIONS = "OKI66K", SEED_NAME = "PropagateLRB seeds";

    private Map<Address, int[]> readSeeds() {
        Map<Address, int[]> r = new TreeMap<>();
        String text = currentProgram.getOptions(SEED_OPTIONS).getString(SEED_NAME, "");
        for (String item : text.split(";")) {
            item = item.trim();
            if (item.isEmpty()) continue;
            String[] f = item.split("[:=]");
            int k = f.length == 3 ? Arrays.asList(NAMES).indexOf(f[1].trim().toUpperCase()) : -1;
            try {
                if (k < 0) throw new NumberFormatException();
                Address a = toAddr(Long.parseLong(f[0].trim(), 16));
                int v = Integer.parseInt(f[2].trim(), 16) & 0xFFFF;
                r.computeIfAbsent(a, x -> new int[] { TOP, TOP })[k] = v;
            } catch (NumberFormatException e) {
                println("PropagateLRB: bad seed '" + item + "', ignored");
            }
        }
        return r;
    }

    private static int[] seeded(Map<Address, int[]> seeds, Address a, int[] s) {
        int[] v = seeds.get(a);
        if (v != null) for (int k = 0; k < 2; k++) if (v[k] != TOP) s[k] = v[k];
        return s;
    }

    private long countRefs() {
        long n = 0;
        AddressIterator it = currentProgram.getReferenceManager().getReferenceSourceIterator(
                currentProgram.getMemory(), true);
        while (it.hasNext()) {
            n += currentProgram.getReferenceManager().getReferencesFrom(it.next()).length;
        }
        return n;
    }
}
