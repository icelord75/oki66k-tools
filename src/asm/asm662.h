#ifndef ASM662_H
#define ASM662_H

#include <stdio.h>
#include <string.h>

typedef unsigned char u8;

struct symbol
{
	const char *name;
	int value;
	int init;
};

extern int lineno;

/* get existing symbol or construct a new one */
extern struct symbol *get_symbol(const char *name);
extern void set_symbol_value(struct symbol *sym, int value);
extern int  get_symbol_value(struct symbol *sym);

/* set and get the program counter */
extern void set_pc(int addr);
extern int  get_pc(void);

/* emit an instruction at the current PC and increment PC by nbytes */
/* note: does nothing but increment PC unless this is the final pass of
 * assembly */
extern void emit(const u8 *instr, int nbytes);
extern void emit_words(const unsigned short *words, int nwords);

#if defined(__GNUC__)
#define ASM662_PRINTF(f, a) __attribute__((format(printf, f, a)))
#else
#define ASM662_PRINTF(f, a)
#endif
extern void emit_warning(const char *str, ...) ASM662_PRINTF(1, 2);
extern void emit_error(const char *str, ...) ASM662_PRINTF(1, 2);

extern void preload_bin(const char *fname);

/* lexer.c */
extern int  lexer_load(FILE *fp);
extern void lexer_rewind(void);
extern int  yylex(void);

/* main.c */
extern void yyerror(const char *msg);

#endif
