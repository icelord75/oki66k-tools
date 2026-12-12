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
// target chip (-m): selects the SFR name table
static int chip = 66207;

// ---- user symbol file (-s): names and comments for known addresses ----
//   ROM <hex> <name> [; comment]   label for code or a data table
//   RAM <hex> <name> [; comment]   name for a RAM/SFR address (emitted as EQU)
//   CMT <hex> ; text               comment line placed before that address
static map<unsigned, string> _romsym, _ramsym;
static multimap<unsigned, string> _comments;
static vector<pair<unsigned, string> > _ramsym_order;

static int load_symbols(const char *fname)
{
        FILE *fp = fopen(fname, "rt");
        if(!fp) { fprintf(stderr, "unable to open symbol file %s\n", fname); return -1; }
        char line[1024]; int lineno = 0, n = 0;
        while(fgets(line, sizeof(line), fp)) {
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
extern "C" const char *get_rom_label(unsigned addr)
{
        static char lbuf[64];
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
        map<unsigned, string>::iterator u = _romsym.find(addr);
        if(u != _romsym.end())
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
        get_rom_label(addr);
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
                        d = f(D, buf);
                        if(d == -1 && D->dd > 1) {
                                // DD unknown: take the first value that decodes
                                D->dd = 1;
                                if((d=f(D, buf)) == -1) {
                                        D->dd = 0;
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
                                if((d=f(D, buf)) == -1) {
                                        sprintf(linebuf, "; invalid opcode encountered @%04X;"
                                                " halting", pc);
                                        out->add_warn(pc, linebuf);
                                        break;
                                } else {
                                        out->add_warn(pc, "; warning: had to flip DD");
                                }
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
        dasm_state ds;
        DASMOutput dout;
        DASMQueue dq;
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

        if(argc < 3) {
                printf("dasm662 %s\n", OKI66K_VERSION);
                printf("usage: %s [-m chip] [-s symfile] <binfile> <outfile> [min tableaddr] "
                       "[max tableaddr] [ignore tableaddr...]\n", argv[0]);
                printf("\t-m chip: SFR names for 66207 (default) or 66911 (Honda M66911, e.g. P13)\n"
                       "\t-V: print the version\n");
                printf("\t-s symfile: names/comments for known addresses, lines of\n"
                       "\t  ROM <hex> <name> [; comment] | RAM <hex> <name> [; comment] | CMT <hex> ; text\n");
                printf("\tmin/max tableaddr are the low and high addresses to\n"
                       "\t  consider as addresses when seen in the code\n"
                       "\tignore tableaddrs are the addresses inside that range\n"
                       "\t  that should be considered as numerical values instead.\n");
                return 0;
        }

        // mask all ROM as unseen data
        memset(ds.mask, 0, sizeof(ds.mask));
        memset(ds.rom, 0xff, sizeof(ds.rom));

        fp = fopen(argv[1], "rb");
        if(!fp) {
                printf("unable to open %s\n", argv[1]);
                return -1;
        }
        if(fread(ds.rom, 1, sizeof(ds.rom), fp) == 0) {
                printf("unable to read %s\n", argv[1]);
                fclose(fp);
                return -1;
        }
        fclose(fp);

        if(!strcmp(argv[2], "-")) {
                fp = stdout;
        } else {
                fp = fopen(argv[2], "wt");
                if(!fp) {
                        printf("unable to write %s\n", argv[2]);
                        return -1;
                }
        }

        if(symfile) {
                int n = load_symbols(symfile);
                if(n < 0) return -1;
                // user labels go in first, so they win over generated names
                for(map<unsigned, string>::iterator u=_romsym.begin(); u!=_romsym.end(); ++u)
                        dout.add_label(u->first, u->second);
        }

        // init 66207 entry vectors
        init_66207(&ds, &dq, &dout);
        // named RAM addresses become EQUs at the top so the listing reassembles
        for(size_t k=0; k<_ramsym_order.size(); k++) {
                char eq[256];
                unsigned a = _ramsym_order[k].first;
                snprintf(eq, sizeof(eq), "%-23s EQU 0%04xh%s%s", _ramsym[a].c_str(), a,
                         _ramsym_order[k].second.empty() ? "" : "   ; ",
                         _ramsym_order[k].second.c_str());
                dout.add_ref(0, eq);
        }

        if(argv[3]) tbladdr_lo = hextoi(argv[3]);
        if(argv[4]) tbladdr_hi = hextoi(argv[4]);

        // add user table exclusion addresses
        for(int i=5; i<argc; i++) {
//		dq.add(addr, 0xffff, string("user_")+argv[i], 0, 0xffff);
                // treat these as table exclusions instead
                dout.add_ignore(hextoi(argv[i]));
        }

        // perform disassembly
        dasm(&ds, &dq, &dout);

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
