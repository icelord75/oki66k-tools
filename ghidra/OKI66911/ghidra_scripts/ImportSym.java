// Import a dasm662 symbol file (the -s format) into the current program:
//   ROM <hex> <name> [; comment]  -> label (function name if one starts there)
//                                    in program memory, comment as plate/EOL
//   RAM <hex> <name> [; comment]  -> label in the DATA space (SFRs, RAM)
//   CMT <hex> ; text              -> EOL comment in program memory
// Lines starting with ';' and empty lines are skipped. The file is UTF-8.
// Importing again after the file changed is safe: if a name moved to another
// address, the label an earlier import left at the old address is deleted.
// Only imported labels are deleted; user and analysis labels stay.
//
// Run: analyzeHeadless ... -postScript ImportSym.java /path/P13.sym
// or from the Script Manager (asks for the file). Part of oki66k-tools.
//@category OKI66K
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ImportSym extends GhidraScript {
    private static final Pattern LINE = Pattern.compile(
            "^(ROM|RAM|CMT)\\s+([0-9A-Fa-f]+)\\s*([^;\\s]*)\\s*(?:;\\s?(.*))?$");

    private int moved = 0;

    public void run() throws Exception {
        String[] args = getScriptArgs();
        File f = args.length > 0 ? new File(args[0]) : askFile("dasm662 symbol file", "Import");
        AddressSpace code = currentProgram.getAddressFactory().getDefaultAddressSpace();
        AddressSpace data = currentProgram.getAddressFactory().getAddressSpace("DATA");
        if (data == null) {
            printerr("no DATA address space: is this an OKI 66K program?");
            return;
        }
        int rom = 0, ram = 0, cmt = 0, bad = 0, noComment = 0;
        List<String> lines = Files.readAllLines(f.toPath(), StandardCharsets.UTF_8);
        for (int n = 0; n < lines.size(); n++) {
            String ln = lines.get(n).strip();
            if (ln.isEmpty() || ln.startsWith(";")) continue;
            Matcher m = LINE.matcher(ln);
            if (!m.matches()) {
                printerr(f.getName() + ":" + (n + 1) + ": not understood: " + ln);
                bad++;
                continue;
            }
            String kind = m.group(1), name = m.group(3), text = m.group(4);
            long off = Long.parseLong(m.group(2), 16);
            if (text != null && text.isBlank()) text = null;
            try {
                if (kind.equals("CMT")) {
                    if (text == null) { bad++; continue; }
                    appendEol(code.getAddress(off), text);
                    cmt++;
                } else if (kind.equals("ROM")) {
                    if (name.isEmpty()) { bad++; continue; }
                    Address a = code.getAddress(off);
                    Function fn = getFunctionAt(a);
                    if (fn != null) {
                        dropMoved(a, name);
                        fn.setName(name, SourceType.IMPORTED);
                    } else {
                        label(a, name);
                    }
                    if (text != null) {
                        if (fn != null) setPlateComment(a, text); else appendEol(a, text);
                    }
                    rom++;
                } else {
                    if (name.isEmpty()) { bad++; continue; }
                    Address a = data.getAddress(off);
                    label(a, name);
                    if (text != null) {
                        if (currentProgram.getMemory().contains(a)) appendEol(a, text);
                        else noComment++;
                    }
                    ram++;
                }
            } catch (Exception e) {
                printerr(f.getName() + ":" + (n + 1) + ": " + e.getMessage());
                bad++;
            }
        }
        println(String.format("ImportSym: ROM %d, RAM %d, CMT %d, moved %d, errors %d%s", rom, ram, cmt, moved, bad,
                noComment > 0 ? ", RAM comments without a DATA memory block: " + noComment : ""));
    }

    // make name the primary label at a; keep other labels (e.g. SFR names)
    private void label(Address a, String name) throws Exception {
        dropMoved(a, name);
        for (Symbol s : currentProgram.getSymbolTable().getSymbols(a)) {
            if (s.getName().equals(name)) {
                s.setPrimary();
                return;
            }
        }
        Symbol s = createLabel(a, name, true, SourceType.IMPORTED);
        s.setPrimary();
    }

    // A name that moved to another address in the symbol file: delete the
    // imported global labels with this name at other addresses (left by an
    // earlier import). Labels from other sources (user, analysis) stay.
    private void dropMoved(Address a, String name) {
        for (Symbol s : currentProgram.getSymbolTable().getGlobalSymbols(name)) {
            if (s.getSymbolType() == SymbolType.LABEL && s.getSource() == SourceType.IMPORTED
                    && !s.getAddress().equals(a)) {
                println("ImportSym: " + name + " moved from " + s.getAddress() + " to " + a);
                s.delete();
                moved++;
            }
        }
    }

    private void appendEol(Address a, String text) {
        String old = getEOLComment(a);
        if (old == null || old.isEmpty()) setEOLComment(a, text);
        else if (!old.contains(text)) setEOLComment(a, old + "\n" + text);
    }
}
