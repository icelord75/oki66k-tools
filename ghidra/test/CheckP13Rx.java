// Run on a local P13.bin with the p13 language and -noanalysis.
// Executes the RX check in emulator memory only. No changes to the program.
//@category OKI66K
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSpace;

public class CheckP13Rx extends GhidraScript {
    private void execute(EmulatorHelper cpu, int start, int end) throws Exception {
        cpu.writeRegister("PC", start);
        for (int steps = 0; cpu.getExecutionAddress().getOffset() != end; ++steps) {
            if (steps >= 512 || !cpu.step(monitor))
                throw new Exception("Did not finish at " + cpu.getExecutionAddress());
        }
    }

    private void checkDtc(EmulatorHelper cpu, AddressSpace data) throws Exception {
        // Code 24: both edge directions, timeout and the RPM boundary.
        for (int n = 0; n < 128; n++) {
            int old = n & 1, pin = (n >> 1) & 1, bad = (n >> 2) & 1;
            int rpm = 12 + ((n >> 3) & 1), timer = (n >> 4) & 1;
            int config = (n >> 5) & 1, latched = n >> 6;
            cpu.writeMemoryValue(data.getAddress(0x221), 1, config << 1);
            cpu.writeMemoryValue(data.getAddress(0x212), 1, latched << 7);
            cpu.writeMemoryValue(data.getAddress(0x237), 1, old);
            cpu.writeMemoryValue(data.getAddress(0x21), 1, pin << 3);
            cpu.writeMemoryValue(data.getAddress(0x238), 1, bad << 1);
            cpu.writeMemoryValue(data.getAddress(0x289), 1, rpm);
            cpu.writeMemoryValue(data.getAddress(0x2fd), 1, timer);
            cpu.writeMemoryValue(data.getAddress(0x9a), 1, 0xff);
            execute(cpu, 0x38cb, 0x38fb);
            boolean active = config != 0 && latched == 0;
            boolean reload = active && old != pin && (rpm < 13 || bad == 0);
            boolean request = active && !reload && timer == 0;
            if (((cpu.readMemoryByte(data.getAddress(0x9a)) & 8) != 0) != request ||
                cpu.readMemoryByte(data.getAddress(0x2fd)) != (reload ? 10 : timer))
                throw new Exception("Code 24 mismatch at case " + n);
        }
        // Code 23: frame status, two fault masks and heartbeat timer.
        for (int n = 0; n < 128; n++) {
            int status = n & 7, timer = (n >> 3) & 1;
            cpu.writeMemoryValue(data.getAddress(0x238), 1, status);
            cpu.writeMemoryValue(data.getAddress(0x2fd), 1, timer);
            cpu.writeMemoryValue(data.getAddress(0x210), 2, (n & 16) != 0 ? 4 : 0);
            cpu.writeMemoryValue(data.getAddress(0x212), 1, n & 0x60);
            cpu.writeMemoryValue(data.getAddress(0x9a), 1, 0xff);
            execute(cpu, 0x139d, 0x13bb);
            boolean request = status == 4 && timer != 0 && (n & 0x70) == 0;
            if (((cpu.readMemoryByte(data.getAddress(0x9a)) & 4) != 0) != request)
                throw new Exception("Code 23 mismatch at case " + n);
        }
        println("DTC OK 128 cases each for codes 23 and 24");
    }

    // Isolate the request scan and the two confirmation stages. Simulate
    // elapsed countdowns, skipping VCAL 4 and stopping before storage.
    private void checkManager(EmulatorHelper cpu, AddressSpace data) throws Exception {
        for (int index : new int[]{19,20}) {
            int bit = 1 << (index - 17);
            cpu.writeMemoryValue(data.getAddress(0x2bf), 1, 0);
            cpu.writeMemoryValue(data.getAddress(0xf1), 1, 0);
            for (int pass = 0; pass < 3; pass++) {
                cpu.writeRegister("er1", 0);
                cpu.writeRegister("er2", bit);
                if (pass > 0) cpu.writeMemoryValue(data.getAddress(0x2d9), 1, 0);
                execute(cpu, 0x1cff, pass == 0 ? 0x1d38 : 0x1d95);
                if (pass > 0) execute(cpu, 0x1da4, pass == 1 ? 0x1e04 : 0x1dcf);
                if (cpu.readMemoryByte(data.getAddress(0x2bf)) != index ||
                    cpu.readMemoryByte(data.getAddress(0x2d9)) != (pass == 0 ? 15 : 5) ||
                    cpu.readMemoryByte(data.getAddress(0xf1)) != (pass == 1 ? index : 0) ||
                    (pass == 2 && cpu.readRegister("AL").intValue() != index + 4))
                    throw new Exception("DTC index " + index + " failed at stage " + pass);
            }
            cpu.writeRegister("er1", 0);
            cpu.writeRegister("er2", 0);
            execute(cpu, 0x1cff, 0x1d38);
            if (cpu.readMemoryByte(data.getAddress(0x2bf)) != 0 ||
                cpu.readMemoryByte(data.getAddress(0x2d9)) != 0)
                throw new Exception("DTC request did not clear");
        }
        println("Manager OK: indices 19/20, timers 15 then 5, codes 23/24");
    }

    public void run() throws Exception {
        AddressSpace data = currentProgram.getAddressFactory().getAddressSpace("DATA");
        EmulatorHelper cpu = new EmulatorHelper(currentProgram);
        int accepted = 0;
        try {
            for (int w = 0; w < 65536; w += 16) {
                cpu.writeRegister("LRB", 0x40);
                cpu.writeRegister("PSWH", 0);
                cpu.writeMemoryValue(data.getAddress(0xd0), 2, w);
                cpu.writeMemoryValue(data.getAddress(0x238), 1, 0);
                execute(cpu, 0x25f1, 0x261b);
                int status = cpu.readMemoryByte(data.getAddress(0x238)) & 6;
                boolean good = (w & 0x30) == 0x30 &&
                    (Integer.bitCount(w & 0xaa80) & 1) == 0 &&
                    (Integer.bitCount(w & 0x5540) & 1) == 0;
                int expected = (good ? 0 : 2) | ((w >> 6) & 4);
                int value = cpu.readRegister("r5").intValue();
                if (status != expected || value != w >> 9)
                    throw new Exception(String.format("RX %04X status=%d expected=%d r5=%d", w, status, expected, value));
                if ((status & 2) == 0) accepted++;
            }
            println("RX OK 4096 words, accepted " + accepted);
            checkDtc(cpu, data);
            checkManager(cpu, data);
        } finally {
            cpu.dispose();
        }
    }
}
