#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include "asm662.h"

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

static void init_66207(void)
{
	int i=0;
#define makesfr(name) set_symbol_value(get_symbol(name), i++)
#include "../66207_regs.h"
#undef makesfr
}


int main(int argc, char **argv)
{
	int i,npasses=2;
	FILE *fin, *fout;
	if(argc < 3) {
		fprintf(stderr, "usage: %s infile.asm outfile.bin\n", argv[0]);
		return 1;
	}
	init_66207();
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

