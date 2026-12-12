extern "C" {
#include "dasm.h"
}
#include "dasmq.h"
#include "dasmout.h"
#include <vector>
#include <strings.h>
#include "../version.h"

static dasm_state *_D;
static DASMQueue *_dqueue;
static DASMOutput *_dout;
// these are appropriate for Honda OBD1 ROMs but will probably need to
// be overridden at the commandline.
static unsigned tbladdr_lo=0x5465,tbladdr_hi=0x7ff0;
// lowest value of a 16-bit immediate that is shown as a user ROM name
static const unsigned ROMSYM_IMM_MIN = 0x400;
// target chip (-m): selects the SFR name table
static int chip = 66207;

// VCAL return ABI (-v): DD after VCAL n returns, -1 = unchanged. The
// disassembler cannot follow a VCAL service back to its caller, so the mode
// each service returns in is given here. "p13": checked in the code of all
// Honda P13 images (VCAL 0,2 end in byte mode, 1,3,5,6 in word mode, 4,7
// keep the caller's mode); default for -m 66911.
static int vcal_dd[8] = { -1, -1, -1, -1, -1, -1, -1, -1 };
static const int vcal_dd_p13[8] = { 0, 1, 0, 1, -1, 1, 1, -1 };
static const char *vcal_abi = NULL;

// parse -v: "p13", "none" or a list like "0=0,1=1,3=1"
static bool set_vcal_abi(const char *spec)
{
        for(int n=0; n<8; n++) vcal_dd[n] = -1;
        if(!strcmp(spec, "none")) return true;
        if(!strcmp(spec, "p13")) {
                memcpy(vcal_dd, vcal_dd_p13, sizeof(vcal_dd));
                return true;
        }
        const char *p = spec;
        while(*p) {
                if(p[0] < '0' || p[0] > '7' || p[1] != '=' || (p[2] != '0' && p[2] != '1'))
                        return false;
                vcal_dd[p[0]-'0'] = p[2]-'0';
                p += 3;
                if(*p == ',') p++;
                else if(*p) return false;
        }
        return true;
}

// ---- user symbol file (-s): names and comments for known addresses ----
//   ROM <hex> <name> [; comment]   label for code or a data table
//   RAM <hex> <name> [; comment]   name for a RAM/SFR address (emitted as EQU)
//   CMT <hex> ; text               comment line placed before that address
static map<unsigned, string> _romsym, _ramsym;
static multimap<unsigned, string> _comments;
static vector<pair<unsigned, string> > _ramsym_order;

// one line of any length, without the newline; false at end of file
static bool read_line(FILE *fp, string &s)
{
        s.clear();
        int c;
        while((c = getc(fp)) != EOF) {
                if(c == '\n') return true;
                s += (char)c;
        }
        return !s.empty();
}

static int load_symbols(const char *fname)
{
        FILE *fp = fopen(fname, "rt");
        if(!fp) { fprintf(stderr, "unable to open symbol file %s\n", fname); return -1; }
        string sline; int lineno = 0, n = 0;
        while(read_line(fp, sline)) {
                vector<char> lbuf(sline.begin(), sline.end());
                lbuf.push_back(0);
                char *line = &lbuf[0];
                lineno++;
                char *nl = strpbrk(line, "\r\n"); if(nl) *nl = 0;
                string comment;
                char *semi = strchr(line, ';');
                if(semi) { comment = semi + 1; *semi = 0;
                        size_t b = comment.find_first_not_of(" \t");
                        comment = (b == string::npos) ? "" : comment.substr(b); }
                char kind[16] = "", name[128] = ""; unsigned addr;
                int f = sscanf(line, "%15s %x %127s", kind, &addr, name);
                if(f < 1) continue;               // blank or comment-only line
                if(f < 2) { fprintf(stderr, "%s:%d: bad line\n", fname, lineno); continue; }
                if(!strcasecmp(kind, "ROM") && f == 3) {
                        _romsym[addr] = name;
                        if(!comment.empty()) _comments.insert(make_pair(addr, comment));
                } else if(!strcasecmp(kind, "RAM") && f == 3) {
                        _ramsym[addr] = name;
                        _ramsym_order.push_back(make_pair(addr, comment));
                } else if(!strcasecmp(kind, "CMT")) {
                        _comments.insert(make_pair(addr, comment));
                } else {
                        fprintf(stderr, "%s:%d: unknown entry\n", fname, lineno); continue;
                }
                n++;
        }
        fclose(fp);
        return n;
}
// ---- subroutine return mode (-c): DD after CAL/SCAL ----
// The disassembler keeps the caller's DD after a call, but some subroutines
// return in a fixed mode (e.g. they end with L A,er0 or LB A,ACC before RT).
// dasm662 therefore runs several passes. After each pass it follows every
// called subroutine through the code found so far to its RT instructions
// (see classify). A subroutine that writes DD on every path and reaches all
// its RTs in the same mode returns in that mode; the next pass continues
// after each call to it in that mode and marks the place with
// "; DD=n after return from XXXX". Stops when the set of such subroutines
// no longer changes (at most 8 passes).
extern "C" { int dd_written = 0; }      // set by any DD write while decoding

struct insn_rec {
        bool valid, ft, call, rt, indirect, sets_dd;
        unsigned char dd_in, dd_out;
        int call_target;                // CAL/SCAL target, -1 otherwise
        unsigned len;
        vector<unsigned> targets;       // jump/branch targets (not calls)
};
static vector<insn_rec> _rec(0x8000);
static bool _recording = false;         // inside the decode of one instruction
static vector<unsigned> _cur_targets;
static bool _cur_call;
static int _cur_call_target;            // CAL/SCAL target, -1 for others
static int _cur_ret_dd;                 // DD applied after the call, -1 = none
static bool call_dd_on = true;
static map<unsigned, int> _ret_dd;      // subroutine -> DD after it returns
static int _pass = 1;                   // current pass (-c)

extern "C" void do_call(unsigned addr)
{
        _cur_call = true;
        _cur_call_target = addr & 0xffff;
        map<unsigned, int>::iterator r = _ret_dd.find(addr & 0xffff);
        if(r != _ret_dd.end()) {
                dd_written = 1;         // the call leaves a known mode
                if(_D->dd != r->second) {
                        _D->dd = r->second;
                        _cur_ret_dd = r->second;
                }
        }
}

// Classification of a called subroutine by the mode it returns in:
// 0 or 1 = always that mode, R_PASS = never writes DD (returns in the
// caller's mode), R_MIXED = depends on the path or not known, R_UNKNOWN = not
// classified yet (calls a subroutine that is not classified yet).
enum { R_PASS = 2, R_MIXED = -1, R_UNKNOWN = -2 };
static map<unsigned, int> _cls;

static int cls_of(unsigned t)
{
        map<unsigned, int>::iterator c = _cls.find(t);
        return c == _cls.end() ? R_UNKNOWN : c->second;
}

// Follow the code from entry (jumps and branches; calls by the class of the
// called subroutine) keeping the DD value along each path: 2 = not written
// yet on this path. Every RT must be reached either with DD written, all in
// the same mode, or always unwritten.
static int classify(unsigned entry)
{
        vector<char> seen(0x8000*3, 0);           // state = address*3 + DD
        vector<pair<unsigned, int> > todo(1, make_pair(entry, 2));
        int v = -1;
        bool pass = false;
        while(!todo.empty()) {
                unsigned a = todo.back().first;
                int dd = todo.back().second;
                todo.pop_back();
                if(a >= 0x8000 || seen[a*3+dd]) continue;
                seen[a*3+dd] = 1;
                const insn_rec &r = _rec[a];
                if(!r.valid) continue;
                if(r.indirect) return R_MIXED;
                if(r.call_target >= 0) {
                        int c = cls_of(r.call_target);
                        if(c == R_UNKNOWN || c == R_MIXED) return c;
                        if(c != R_PASS) dd = c;
                } else if(r.sets_dd) {
                        if(r.dd_out > 1) return R_MIXED;
                        dd = r.dd_out;
                }
                if(r.rt) {
                        if(dd > 1) pass = true;
                        else if(v >= 0 && v != dd) return R_MIXED;
                        else v = dd;
                        continue;
                }
                if(r.ft) todo.push_back(make_pair(a + r.len, dd));
                for(size_t k=0; k<r.targets.size(); k++) todo.push_back(make_pair(r.targets[k], dd));
        }
        if(pass) return v >= 0 ? R_MIXED : R_PASS;
        return v >= 0 ? v : R_MIXED;              // no RT found
}

// after a pass: classify every called subroutine (repeated until stable, so
// callers see the classes of their callees), then keep those that always
// return in one mode. Returns true if that set changed.
static bool update_ret_dd()
{
        vector<unsigned> targets;
        vector<char> is_target(0x8000, 0);
        for(unsigned a=0; a<0x8000; a++) {
                int t = _rec[a].valid ? _rec[a].call_target : -1;
                if(t >= 0 && t < 0x8000 && !is_target[t]) {
                        is_target[t] = 1;
                        targets.push_back(t);
                }
        }
        _cls.clear();
        for(int round = 0; round < 64; round++) {
                bool changed = false;
                for(size_t k=0; k<targets.size(); k++) {
                        int c = classify(targets[k]);
                        if(c != cls_of(targets[k])) { _cls[targets[k]] = c; changed = true; }
                }
                if(!changed) break;
        }
        map<unsigned, int> ret;
        for(map<unsigned, int>::iterator c=_cls.begin(); c!=_cls.end(); ++c)
                if(c->second == 0 || c->second == 1) ret[c->first] = c->second;
        if(ret == _ret_dd) return false;
        _ret_dd = ret;
        return true;
}

extern "C" const char *get_rom_label(unsigned addr)
{
        static char lbuf[64];
        if(_recording && addr < 0x8000) _cur_targets.push_back(addr);
        if(addr >= 0x8000) {
                // outside the 32K ROM image: nothing to follow or label
                sprintf(lbuf, "0%04xh", addr);
                return lbuf;
        }
        const char *l = _dout->get_label(addr);
        if(l) {
                _dqueue->add(addr, _D->pc, l, _D->dd, _D->lrb, _D->usp);
                return l;
        }
        sprintf(lbuf, "label_%04x", addr);
        _dqueue->add(addr, _D->pc, lbuf, _D->dd, _D->lrb, _D->usp);
        _dout->add_label(addr, lbuf);
        return lbuf;
}

extern "C" const char *get_romtable_label(unsigned addr)
{
        static char lbuf1[64], lbuf2[64];
        static char *lbuf=lbuf2;
        lbuf = (lbuf == lbuf1) ? lbuf2 : lbuf1;
        // a user ROM name only from 0x400 up: below that a 16-bit immediate
        // is as likely a RAM/SFR address or a plain constant (SUB A,#0043h
        // is not "SUB A,#isr_serial")
        map<unsigned, string>::iterator u = _romsym.find(addr);
        if(u != _romsym.end() && addr >= ROMSYM_IMM_MIN)
                return u->second.c_str();
        if(!_dout->ignore(addr) &&
           (addr >= tbladdr_lo && addr < tbladdr_hi)) {
                const char *l = _dout->get_label(addr);
                if(l) return l;
                sprintf(lbuf, "tbl_%04x", addr);
                _dout->add_label(addr, lbuf);
                return lbuf;
        }
        sprintf(lbuf, "0%04xh", addr);
        return lbuf;
}

static map<unsigned, const char *> _SFRs;
extern "C" const char *get_ram_label(unsigned addr, int digits)
{
        static char lbuf1[64], lbuf2[64];
        static char *lbuf=lbuf2;
        lbuf = (lbuf == lbuf1) ? lbuf2 : lbuf1;
        map<unsigned, string>::iterator u = _ramsym.find(addr);
        if(u != _ramsym.end())
                return u->second.c_str();
        map<unsigned, const char *>::iterator i =
                _SFRs.find(addr);
        if(i != _SFRs.end())
                return (*i).second;
        sprintf(lbuf, "0%0*xh", digits, addr);
        return lbuf;
}

const unsigned vcal_base=0x28;
extern "C" void do_vcal(unsigned n)
{
        unsigned addr = _D->rom[vcal_base+n*2]|(_D->rom[vcal_base+n*2+1]<<8);
        get_rom_label(addr);            // queues the service with the caller's DD
        _cur_call = true;
        if(n < 8 && vcal_dd[n] >= 0) {
                _D->dd = vcal_dd[n];    // mode after the service returns
                dd_written = 1;
        }
}

// ---- serial-port parameter table (Honda P13, -m 66911) ----
// The port service reads parameter n through two tables: a word table of
// pointers and a byte table of types (0 = subroutine, 1 = RAM byte, 2 = ROM
// byte, 0xFF = zero). Type 0 entries are reached only by J [DP], so the code
// walk never sees them. The routine is found by its bytes, not by address:
//   CMPB A,#n-1 ; JGT ; CLRB ACCH ; MOV X1,A ; SLLB A          (C6 nn ... 50 53)
//   LC A,ptrs[ACC] ; MOV DP,A ; LCB A,types[X1] ; CMPB A,#0 ; JNE +2 ; J [DP]
// When the walk decodes that J [DP], every type 0 entry is queued with the DD,
// LRB and USP of the jump.
static int _ptab_jump = -1;             // address of the J [DP], -1 = not found
static unsigned _ptab_ptrs, _ptab_types, _ptab_n;

static void find_param_table(const unsigned char *rom)
{
        static const int sig[16] = { 0xB5,0x06,0xA9,-1,-1,0x52,0x90,0xAB,-1,-1,
                                     0xC6,0x00,0xCE,0x02,0x92,0x22 };
        _ptab_jump = -1;
        for(unsigned a = 9; a + 16 <= 0x8000; a++) {
                int k;
                for(k=0; k<16; k++)
                        if(sig[k] >= 0 && rom[a+k] != sig[k]) break;
                if(k < 16) continue;
                if(rom[a-9] != 0xC6 || rom[a-2] != 0x50 || rom[a-1] != 0x53) continue;
                _ptab_ptrs = rom[a+3] | (rom[a+4] << 8);
                _ptab_types = rom[a+8] | (rom[a+9] << 8);
                _ptab_n = rom[a-8] + 1;
                if(_ptab_ptrs + 2*_ptab_n > 0x8000 || _ptab_types + _ptab_n > 0x8000) continue;
                _ptab_jump = a + 14;
                return;
        }
}

static void queue_param_subs(dasm_state *D, unsigned from)
{
        for(unsigned i=0; i<_ptab_n; i++) {
                if(D->rom[_ptab_types+i] != 0) continue;
                unsigned p = D->rom[_ptab_ptrs+2*i] | (D->rom[_ptab_ptrs+2*i+1] << 8);
                if(p >= 0x8000) continue;
                const char *l = _dout->get_label(p);
                char lbuf[32];
                if(!l) {
                        sprintf(lbuf, "ser_param_%02x", i);
                        _dout->add_label(p, lbuf);
                        l = lbuf;
                }
                _dqueue->add(p, from, l, D->dd, D->lrb, D->usp);
        }
}

// D->dd: 0 or 1, or 2 = unknown (after a write to PSW/PSWH whose value
// the disassembler cannot know)
static const char *ddstr(unsigned dd)
{
        return dd == 0 ? "0" : dd == 1 ? "1" : "?";
}

void dasm(dasm_state *D, DASMQueue *dqueue, DASMOutput *out)
{
        dasmfunc f;
        int d;
        char linebuf[1024];
        char lrb[64], usp[64];

        _D = D;
        _dqueue = dqueue;
        _dout = out;
        while(!dqueue->empty()) {
                D->pc = dqueue->front().addr;
                D->dd = dqueue->front().dd;
                D->lrb = dqueue->front().lrb;
                D->usp = dqueue->front().usp;
                {
                        unsigned f = dqueue->front().from;
                        if(f == 0xffff) {
                                sprintf(linebuf, "%-30s ; %04X called by user",
                                        "", D->pc);
                        } else {
                                if(D->lrb == 0xffff)
                                        strcpy(lrb, "???");
                                else
                                        sprintf(lrb, "%01X%02X",
                                                D->lrb>>5, (D->lrb&0x1f)<<3);
                                if(D->usp == 0xffff)
                                        strcpy(usp, "???");
                                else
                                        sprintf(usp, "%03X", D->usp);
                                sprintf(linebuf, "%-30s ; %04X from %04X "
                                        "(DD%s,%s,%s)", "", D->pc, f, ddstr(D->dd), lrb, usp);
                        }
                        out->add_ref(D->pc, linebuf);
                }
                dqueue->pop_front();

                while(D->pc < 0x8000 && !D->mask[D->pc]) {
                        char buf[256];
                        int i;
                        unsigned pc = D->pc; // keep old PC value
                        f = dasmtable[D->rom[pc]];
                        if(!f) {
                                sprintf(linebuf, "; opcode %02x invalid @%04X; halting",
                                        D->rom[pc], pc);
                                out->add_warn(pc, linebuf);
                                break;
                        }
                        // MB C,PSWH.4 copies DD to C, so the next JGE/JLT
                        // branches on DD itself (vcal_7 does this): the
                        // target runs in one mode and the fall-through in
                        // the other, whatever mode the caller had
                        int dd_branch = -1;     // DD at the branch target
                        if(pc >= 2 && D->rom[pc-2] == 0xA2 && D->rom[pc-1] == 0x2C &&
                           _rec[pc-2].valid && _rec[pc-2].len == 2 &&
                           (D->rom[pc] == 0xCD || D->rom[pc] == 0xCA)) {
                                dd_branch = D->rom[pc] == 0xCD ? 0 : 1;   // JGE: C=0
                                D->dd = dd_branch;
                        }
                        unsigned char dd_in = D->dd;
                        _recording = true;
                        _cur_targets.clear(); _cur_call = false;
                        _cur_call_target = -1; _cur_ret_dd = -1; dd_written = 0;
                        d = f(D, buf);
                        if(d == -1 && D->dd > 1) {
                                // DD unknown: take the first value that decodes
                                D->dd = 1;
                                _cur_targets.clear(); _cur_call = false; _cur_call_target = -1; _cur_ret_dd = -1; dd_written = 0;
                                if((d=f(D, buf)) == -1) {
                                        D->dd = 0;
                                        _cur_targets.clear(); _cur_call = false; _cur_call_target = -1; _cur_ret_dd = -1; dd_written = 0;
                                        d = f(D, buf);
                                }
                                if(d == -1) {
                                        sprintf(linebuf, "; invalid opcode encountered @%04X;"
                                                " halting", pc);
                                        out->add_warn(pc, linebuf);
                                        break;
                                }
                                sprintf(linebuf, "; warning: DD unknown after PSW write,"
                                        " assumed DD=%d", D->dd);
                                out->add_warn(pc, linebuf);
                        } else if(d == -1) {
                                D->dd^=1;
                                _cur_targets.clear(); _cur_call = false; _cur_call_target = -1; _cur_ret_dd = -1; dd_written = 0;
                                if((d=f(D, buf)) == -1) {
                                        sprintf(linebuf, "; invalid opcode encountered @%04X;"
                                                " halting", pc);
                                        out->add_warn(pc, linebuf);
                                        break;
                                } else {
                                        out->add_warn(pc, "; warning: had to flip DD");
                                }
                        }
                        if(dd_branch >= 0) {
                                D->dd = dd_branch ^ 1;  // fall-through
                                sprintf(linebuf, "; DD = C: target DD=%d, fall-through DD=%d",
                                        dd_branch, dd_branch ^ 1);
                                out->add_warn(pc, linebuf);
                        }
                        if(D->lrb == 0xffff)
                                strcpy(lrb, "???");
                        else
                                sprintf(lrb, "%01X%02X",
                                        D->lrb>>5, (D->lrb&0x1f)<<3);
                        if(D->usp == 0xffff)
                                strcpy(usp, "???");
                        else
                                sprintf(usp, "%03X", D->usp);

                        sprintf(linebuf, "%-30s ; %04X %s %s %s ", buf, pc,
                                ddstr(D->dd), lrb, usp);
                        for(i=0; i<d; i++) {
                                sprintf(buf, "%02X", D->rom[pc+i]);
                                strcat(linebuf, buf);
                        }
                        out->add_line(pc, linebuf);
                        for(i=0; i<d; i++) D->mask[pc+i] = 1;
                        {
                                insn_rec &r = _rec[pc];
                                r.valid = true;
                                r.len = d;
                                r.dd_in = dd_in;
                                r.dd_out = D->dd;
                                r.ft = (D->pc == pc + (unsigned)d);
                                r.call = _cur_call;
                                r.rt = (D->rom[pc] == 0x01);            // RT (not RTI)
                                r.indirect = !r.ft && !r.rt && _cur_targets.empty()
                                        && D->rom[pc] != 0x02 && D->rom[pc] != 0xff;
                                r.targets = _cur_call ? vector<unsigned>() : _cur_targets;
                                r.call_target = _cur_call_target;
                                r.sets_dd = dd_written != 0;
                        }
                        _recording = false;
                        if((int)pc == _ptab_jump)
                                queue_param_subs(D, pc);
                        if(_cur_ret_dd >= 0) {
                                sprintf(linebuf, "; DD=%d after return from %04X", _cur_ret_dd,
                                        (unsigned)_cur_call_target);
                                out->add_warn(pc + d, linebuf);
                        }
                }
        }
}

void init_66207(dasm_state *D, DASMQueue *q, DASMOutput *out)
{
        int i=0;
#define makeentry(x) { \
                unsigned a = (D->rom[i+1]<<8) | D->rom[i]; \
                if(a < 0x8000) { q->add(a, i, x, 0, 0xffff, 0xffff); \
                                 out->add_label(a, x); } \
                out->add_label(i, x "_vec"); \
                i+=2; }
        makeentry("int_start");         // 0x0000
        makeentry("int_break");         // 0x0002
        makeentry("int_WDT");           // 0x0004
        makeentry("int_NMI");
        makeentry("int_INT0");
        makeentry("int_serial_rx");
        makeentry("int_serial_tx");
        makeentry("int_serial_rx_BRG");
        makeentry("int_timer_0_overflow");
        makeentry("int_timer_0");
        makeentry("int_timer_1_overflow");
        makeentry("int_timer_1");
        makeentry("int_timer_2_overflow");
        makeentry("int_timer_2");
        makeentry("int_timer_3_overflow");
        makeentry("int_timer_3");
        makeentry("int_a2d_finished");
        makeentry("int_PWM_timer");
        makeentry("int_serial_tx_BRG");
        makeentry("int_INT1");
#undef makeentry
#define makeentry(x) { \
                unsigned a = (D->rom[i+1]<<8) | D->rom[i]; \
                if(a < 0x8000) { out->add_label(a, x); } \
                out->add_label(i, x "_vec"); i+=2; }
        makeentry("vcal_0");
        makeentry("vcal_1");
        makeentry("vcal_2");
        makeentry("vcal_3");
        makeentry("vcal_4");
        makeentry("vcal_5");
        makeentry("vcal_6");
        makeentry("vcal_7");
#undef makeentry
        // the VCAL table is 8 entries (0x28-0x37); mark where it ends so the
        // last entry is printed as a DW of its own
        out->add_label(0x38, "vcal_end");

#define makesfr(name) _SFRs.insert(pair<unsigned,const char*>(i++,name))
        if(chip == 66911) {
#include "../66911_regs.h"
        } else {
#include "../66207_regs.h"
        }
#undef makesfr

        out->add_label(CODE_OFFSET, "code_start");
        if(chip == 66911)
                out->add_ref(0, "; M66911 SFR names: assemble with asm662 -m 66911");
        {
                char abi[128];
                int len = snprintf(abi, sizeof(abi), "; DD after VCAL return (-v %s):",
                                   vcal_abi ? vcal_abi : "none");
                bool any = false;
                for(int n=0; n<8; n++)
                        if(vcal_dd[n] >= 0) {
                                len += snprintf(abi+len, sizeof(abi)-len, " %d=%d", n, vcal_dd[n]);
                                any = true;
                        }
                if(any) out->add_ref(0, abi);
                if(!_ret_dd.empty()) {
                        snprintf(abi, sizeof(abi), "; DD after return: %u subroutines return in a fixed mode"
                                 " (-c on, %d passes), see \"DD=n after return\" lines",
                                 (unsigned)_ret_dd.size(), _pass);
                        out->add_ref(0, abi);
                }
        }
        out->add_ref(0, "org 0000h");
}

unsigned hextoi(const char *s)
{
        unsigned addr=0;
        sscanf(s, "%x", &addr);
        return addr;
}

int main(int argc, char **argv)
{
        FILE *fp;
        const char *symfile = NULL;

        // pull the options (-s <symfile>, -m <chip>, -V) out of the argument list
        for(int i=1; i<argc; i++) {
                if(!strcmp(argv[i], "-V")) {
                        printf("dasm662 %s\n", OKI66K_VERSION);
                        return 0;
                }
                if(!strcmp(argv[i], "-s") && i+1 < argc) {
                        symfile = argv[i+1];
                } else if(!strcmp(argv[i], "-v") && i+1 < argc) {
                        vcal_abi = argv[i+1];
                        if(!set_vcal_abi(vcal_abi)) {
                                fprintf(stderr, "bad -v %s (use p13, none or a list like 1=1,3=1)\n", vcal_abi);
                                return 1;
                        }
                } else if(!strcmp(argv[i], "-c") && i+1 < argc) {
                        if(!strcmp(argv[i+1], "on")) call_dd_on = true;
                        else if(!strcmp(argv[i+1], "off")) call_dd_on = false;
                        else {
                                fprintf(stderr, "bad -c %s (use on or off)\n", argv[i+1]);
                                return 1;
                        }
                } else if(!strcmp(argv[i], "-m") && i+1 < argc) {
                        chip = atoi(argv[i+1]);
                        if(chip != 66207 && chip != 66911) {
                                fprintf(stderr, "unknown chip %s (use 66207 or 66911)\n", argv[i+1]);
                                return 1;
                        }
                } else continue;
                for(int j=i; j+2<=argc; j++) argv[j] = argv[j+2];
                argc -= 2; i--;
        }

        if(!vcal_abi && chip == 66911) {
                vcal_abi = "p13";
                set_vcal_abi(vcal_abi);
        }

        if(argc < 3) {
                printf("dasm662 %s\n", OKI66K_VERSION);
                printf("usage: %s [-m chip] [-v vcalabi] [-c on|off] [-s symfile] <binfile> <outfile> [min tableaddr] "
                       "[max tableaddr] [ignore tableaddr...]\n", argv[0]);
                printf("\t-m chip: SFR names for 66207 (default) or 66911 (Honda M66911, e.g. P13)\n"
                       "\t-v vcalabi: DD after each VCAL returns: p13 (default with -m 66911),\n"
                       "\t  none (default with -m 66207) or a list n=dd, e.g. 1=1,3=1\n"
                       "\t-c on|off: continue after CAL/SCAL in the mode the subroutine\n"
                       "\t  returns in, found over several passes (default on)\n"
                       "\t-V: print the version\n");
                printf("\t-s symfile: names/comments for known addresses, lines of\n"
                       "\t  ROM <hex> <name> [; comment] | RAM <hex> <name> [; comment] | CMT <hex> ; text\n");
                printf("\tmin/max tableaddr are the low and high addresses to\n"
                       "\t  consider as addresses when seen in the code\n"
                       "\tignore tableaddrs are the addresses inside that range\n"
                       "\t  that should be considered as numerical values instead.\n");
                return 0;
        }

        static unsigned char rom[32768];
        memset(rom, 0xff, sizeof(rom));
        fp = fopen(argv[1], "rb");
        if(!fp) {
                printf("unable to open %s\n", argv[1]);
                return -1;
        }
        if(fread(rom, 1, sizeof(rom), fp) == 0) {
                printf("unable to read %s\n", argv[1]);
                fclose(fp);
                return -1;
        }
        fclose(fp);

        if(symfile && load_symbols(symfile) < 0) return -1;
        if(chip == 66911) find_param_table(rom);
        if(argv[3]) tbladdr_lo = hextoi(argv[3]);
        if(argv[4]) tbladdr_hi = hextoi(argv[4]);

        // one pass per round of subroutine return modes (-c); only the last
        // pass is written out
        dasm_state *pds = NULL;
        DASMOutput *pdout = NULL;
        for(_pass = 1; ; _pass++) {
                delete pds; delete pdout;
                pds = new dasm_state;
                pdout = new DASMOutput;
                DASMQueue dq;
                dasm_state &ds = *pds;
                DASMOutput &dout = *pdout;
                // mask all ROM as unseen data
                memset(ds.mask, 0, sizeof(ds.mask));
                memcpy(ds.rom, rom, sizeof(ds.rom));
                for(size_t k=0; k<_rec.size(); k++) _rec[k] = insn_rec();

                // user labels go in first, so they win over generated names
                for(map<unsigned, string>::iterator u=_romsym.begin(); u!=_romsym.end(); ++u)
                        dout.add_label(u->first, u->second);

                // init 66207 entry vectors
                init_66207(&ds, &dq, &dout);
                // named RAM addresses become EQUs at the top so the listing reassembles
                // (built as a string: a fixed buffer cut long comments, also
                // in the middle of a UTF-8 character)
                for(size_t k=0; k<_ramsym_order.size(); k++) {
                        char eq[160];
                        unsigned a = _ramsym_order[k].first;
                        snprintf(eq, sizeof(eq), "%-23s EQU 0%04xh", _ramsym[a].c_str(), a);
                        string line = eq;
                        if(!_ramsym_order[k].second.empty())
                                line += "   ; " + _ramsym_order[k].second;
                        dout.add_ref(0, line);
                }

                // add user table exclusion addresses
                for(int i=5; i<argc; i++) {
                        // treat these as table exclusions instead
                        dout.add_ignore(hextoi(argv[i]));
                }

                // perform disassembly
                dasm(&ds, &dq, &dout);
                if(!call_dd_on || _pass >= 8 || !update_ret_dd()) break;
        }
        dasm_state &ds = *pds;
        DASMOutput &dout = *pdout;

        if(!strcmp(argv[2], "-")) {
                fp = stdout;
        } else {
                fp = fopen(argv[2], "wt");
                if(!fp) {
                        printf("unable to write %s\n", argv[2]);
                        return -1;
                }
        }

        // note: at this point, we can add more entry points and incrementally
        // call dasm(), marking more blocks of code each time.  i.e. for an
        // interactive disassembler.  dump can of course be called after each
        // step to display the results.

//	dasm(&ds, &dq, &dout);

        // user comments: only before data or the start of an instruction,
        // never inside one (that would misplace the line)
        for(multimap<unsigned, string>::iterator c=_comments.begin(); c!=_comments.end(); ++c) {
                unsigned a = c->first;
                if(a >= sizeof(ds.rom)) continue;
                if(ds.mask[a] && !dout.has_line(a)) {
                        fprintf(stderr, "comment at %04X is inside an instruction, skipped\n", a);
                        continue;
                }
                dout.add_ref(a, string("; ") + c->second);
        }

        // write our output to fp
        dout.dump(fp, &ds);

        fclose(fp);

        return 0;
}
