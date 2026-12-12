/*
 * Hand-written lexer for asm662 (replaces the old flex scanner, so flex is
 * no longer needed to build).  It reproduces the old rules exactly:
 *
 *   [0-9][0-9a-f]*h          hex number      (case-insensitive)
 *   0x[0-9a-f]+              hex number
 *   [0-9]+                   decimal number
 *   "[^"]*"                  string
 *   << >>                    shifts
 *   .0 .. .7                 bit selectors
 *   keywords                 directives, registers, mnemonics (any case)
 *   [A-Za-z_][A-Za-z0-9_]*   symbol (case-sensitive)
 *   ;...                     comment to end of line
 *   \n                       NL
 *   anything else            returned as a single character
 *
 * As with flex, the longest match wins and a keyword only matches a whole
 * identifier ("A" is the accumulator, "AB" is a symbol).
 *
 * The whole source is read into memory once; lexer_rewind() restarts it
 * for the next assembler pass.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "asm662.h"
#include "parser.h"

struct keyword {
	const char *name;
	int token;
};

static const struct keyword keywords[] = {
	{ "preload", PRELOAD }, { "romsize", ROMSIZE },
	{ "dw", DW }, { "db", DB }, { "org", ORG }, { "equ", EQU },
	{ "off", OFFSET },
	{ "A", R_A }, { "C", R_C }, { "DP", R_DP }, { "X1", R_X1 },
	{ "X2", R_X2 }, { "USP", R_USP }, { "SSP", R_SSP }, { "LRB", R_LRB },
	{ "PSW", R_PSW }, { "PSWH", R_PSWH }, { "PSWL", R_PSWL },
	{ "er0", R_er0 }, { "er1", R_er1 }, { "er2", R_er2 }, { "er3", R_er3 },
	{ "r0", R_r0 }, { "r1", R_r1 }, { "r2", R_r2 }, { "r3", R_r3 },
	{ "r4", R_r4 }, { "r5", R_r5 }, { "r6", R_r6 }, { "r7", R_r7 },
#include "opcode_kw.h"
};

static const int dot_tokens[8] = {
	DOT0, DOT1, DOT2, DOT3, DOT4, DOT5, DOT6, DOT7
};

static char  *src;     /* whole input, NUL-terminated */
static size_t srclen;
static size_t pos;

int lexer_load(FILE *fp)
{
	size_t cap = 1 << 16, n;
	src = malloc(cap);
	if (!src)
		return -1;
	srclen = 0;
	while ((n = fread(src + srclen, 1, cap - srclen - 1, fp)) > 0) {
		srclen += n;
		if (srclen + 1 >= cap) {
			char *p = realloc(src, cap *= 2);
			if (!p)
				return -1;
			src = p;
		}
	}
	if (ferror(fp))
		return -1;
	src[srclen] = 0;
	pos = 0;
	return 0;
}

/* last token returned; used to supply a final NL when the file does not
 * end with a newline (the grammar requires every statement to end in NL) */
static int last_tok = -1;

void lexer_rewind(void)
{
	pos = 0;
	last_tok = -1;
}

static int next_token(void);

int yylex(void)
{
	int t = next_token();
	if (t == 0 && last_tok != -1 && last_tok != NL)
		t = NL;
	last_tok = t;
	return t;
}

static int at(size_t i)
{
	return i < srclen ? (unsigned char)src[i] : -1;
}

static int is_ident(int c)
{
	return c >= 0 && (isalnum(c) || c == '_');
}

static int lex_number(void)
{
	size_t start = pos, i = pos;
	char buf[64];
	size_t n;

	/* 0x[0-9a-f]+ */
	if (at(i) == '0' && (at(i + 1) == 'x' || at(i + 1) == 'X') && isxdigit(at(i + 2))) {
		i += 2;
		while (isxdigit(at(i)))
			i++;
		n = i - start - 2;
		if (n >= sizeof buf)
			n = sizeof buf - 1;
		memcpy(buf, src + start + 2, n);
		buf[n] = 0;
		pos = i;
		yylval.value = (int)strtoul(buf, NULL, 16);
		return NUMBER;
	}

	/* [0-9][0-9a-f]*h */
	i = start + 1;
	while (isxdigit(at(i)))
		i++;
	if (at(i) == 'h' || at(i) == 'H') {
		n = i - start;
		if (n >= sizeof buf)
			n = sizeof buf - 1;
		memcpy(buf, src + start, n);
		buf[n] = 0;
		pos = i + 1;
		yylval.value = (int)strtoul(buf, NULL, 16);
		return NUMBER;
	}

	/* [0-9]+ */
	i = start;
	while (isdigit(at(i)))
		i++;
	n = i - start;
	if (n >= sizeof buf)
		n = sizeof buf - 1;
	memcpy(buf, src + start, n);
	buf[n] = 0;
	pos = i;
	yylval.value = atoi(buf);
	return NUMBER;
}

static int next_token(void)
{
	int c;

	for (;;) {
		c = at(pos);
		if (c < 0)
			return 0;
		if (c == ' ' || c == '\t' || c == '\r') {
			pos++;
			continue;
		}
		if (c == ';') {
			while (at(pos) >= 0 && at(pos) != '\n')
				pos++;
			continue;
		}
		break;
	}

	if (c == '\n') {
		pos++;
		lineno++;
		return NL;
	}

	if (isdigit(c))
		return lex_number();

	if (isalpha(c) || c == '_') {
		size_t start = pos, i;
		char buf[256];
		size_t n;
		while (is_ident(at(pos)))
			pos++;
		n = pos - start;
		if (n >= sizeof buf)
			n = sizeof buf - 1;
		memcpy(buf, src + start, n);
		buf[n] = 0;
		for (i = 0; i < sizeof keywords / sizeof keywords[0]; i++)
			if (strcasecmp(buf, keywords[i].name) == 0)
				return keywords[i].token;
		yylval.sym = get_symbol(buf);
		return SYMBOL;
	}

	if (c == '"') {
		const char *end = memchr(src + pos + 1, '"', srclen - pos - 1);
		if (end) {
			size_t n = (size_t)(end - (src + pos + 1));
			char *s = malloc(n + 1);
			memcpy(s, src + pos + 1, n);
			s[n] = 0;
			for (size_t k = 0; k < n; k++)
				if (s[k] == '\n')
					lineno++;
			pos += n + 2;
			yylval.string = s;
			return STRING;
		}
		pos++;
		return c;  /* unterminated: a lone quote character, as before */
	}

	if (c == '.' && at(pos + 1) >= '0' && at(pos + 1) <= '7') {
		int d = at(pos + 1) - '0';
		pos += 2;
		return dot_tokens[d];
	}

	if (c == '<' && at(pos + 1) == '<') {
		pos += 2;
		return SHIFTL;
	}
	if (c == '>' && at(pos + 1) == '>') {
		pos += 2;
		return SHIFTR;
	}

	pos++;
	return c;
}
