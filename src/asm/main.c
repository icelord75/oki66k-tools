#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include "asm662.h"
#include "../version.h"

int lineno;
static int pc;
static int finalpass;
static u8  binfile[32768];
static const char *filename;
static int nerrors;

void yyerror(const char *msg)
{
	nerrors++;
	fprintf(stderr, "%s line %d: %s\n", filename, lineno, msg);
}

void set_symbol_value(struct symbol *sym, int value)
{
	/*printf("set symbol %s := %x\n", sym->name, value); */
	sym->init  = 1;
	sym->value = value;
}

int get_symbol_value(struct symbol *sym)
{
	/* printf("get symbol %s = %x\n", sym->name, sym->value); */
	if(finalpass && !sym->init)
		emit_warning("uninitialied symbol %s used here", sym->name);
	return sym->value;
}

void set_pc(int addr) { pc = addr; /* printf("org = %x\n", pc); */ }
int  get_pc(void)     { return pc; }
void emit(const u8 *instr, int nbytes) { 
	if(finalpass) {
		/* int i;
		printf("%04x: ", pc); */

		if(pc+nbytes > 0x8000) {
			emit_error("Code exceeds 32k ROM size!");
			return;
		}
		memcpy(binfile+pc, instr, nbytes);

		/*for(i=0;i<nbytes;i++) {
			printf("%02x ", instr[i]);
		}
		printf("\n"); */
	}
	pc += nbytes; 
}

void emit_words(const unsigned short *words, int nwords)
{
	/* this is endian safe, but slow.  but who cares. */
	int i;
	for(i=0;i<nwords;i++) {
		u8 b = words[i] & 0xff;
		emit(&b, 1);
		b = words[i]>>8;
		emit(&b, 1);
	}
}

extern int yyparse(void);

void emit_warning(const char *str, ...)
{
	if(finalpass) {
		va_list ap;
		va_start(ap, str);
		fprintf(stderr, "%s line %d: warning: ", filename, lineno);
		vfprintf(stderr, str, ap);
		fprintf(stderr, "\n");
	}
}

void emit_error(const char *str, ...)
{
	if(finalpass) {
		nerrors++;
		va_list ap;
		va_start(ap, str);
		fprintf(stderr, "%s line %d: error: ", filename, lineno);
		vfprintf(stderr, str, ap);
		fprintf(stderr, "\n");
	}
}

void preload_bin(const char *fname)
{
	if(finalpass) {
		FILE *fp = fopen(fname, "rb");
		if(!fp) {
			emit_error("preload: can't open %s", fname);
		} else {
			if(fread(binfile, 1, sizeof(binfile), fp) != sizeof(binfile))
				emit_warning("preload: %s is shorter than 32k", fname);
			fclose(fp);
		}
	}
}

/* predefine the SFR names of the target chip (-m) */
static void init_sfrs(int chip)
{
	int i=0;
#define makesfr(name) set_symbol_value(get_symbol(name), i++)
	if(chip == 66911) {
#include "../66911_regs.h"
	} else {
#include "../66207_regs.h"
	}
#undef makesfr
}


int main(int argc, char **argv)
{
	int i,npasses=2,chip=66207,npos=0;
	const char *pos[2] = { NULL, NULL };
	FILE *fin, *fout;
	for(i=1; i<argc; i++) {
		if(!strcmp(argv[i], "-V")) {
			printf("asm662 %s\n", OKI66K_VERSION);
			return 0;
		} else if(!strcmp(argv[i], "-m") && i+1 < argc) {
			chip = atoi(argv[++i]);
			if(chip != 66207 && chip != 66911) {
				fprintf(stderr, "unknown chip %s (use 66207 or 66911)\n", argv[i]);
				return 1;
			}
		} else if(npos < 2) {
			pos[npos++] = argv[i];
		} else {
			npos++;
		}
	}
	if(npos != 2) {
		fprintf(stderr, "asm662 %s\n"
			"usage: %s [-m chip] infile.asm outfile.bin\n"
			"\t-m chip: SFR names for 66207 (default) or 66911 (Honda M66911, e.g. P13)\n"
			"\t-V: print the version\n", OKI66K_VERSION, argv[0]);
		return 1;
	}
	argv[1] = (char *)pos[0];
	argv[2] = (char *)pos[1];
	init_sfrs(chip);
	memset(binfile, 0xff, sizeof(binfile));
	filename = argv[1];
	fin = fopen(filename, "rb");
	if(!fin) {
		printf("can't open input %s\n", argv[1]);
		return 1;
	}
	if(lexer_load(fin) != 0) {
		printf("can't read input %s\n", argv[1]);
		fclose(fin);
		return 1;
	}
	fclose(fin);
	for(i=1;i<=npasses;i++) {
		pc = 0;
		finalpass = i == npasses ? 1 : 0;
		lineno = 1;
		lexer_rewind();
		if(yyparse() != 0)
			return 1;
	}
	if(nerrors) {
		fprintf(stderr, "%s: %d error(s), output not written\n", filename, nerrors);
		return 1;
	}
	fout = fopen(argv[2], "wb");
	if(!fout) {
		printf("can't open output %s\n", argv[2]);
		return 1;
	}
	if(fwrite(binfile, 1, sizeof(binfile), fout) != sizeof(binfile) || fclose(fout) != 0) {
		printf("can't write output %s\n", argv[2]);
		return 1;
	}
	return 0;
}

