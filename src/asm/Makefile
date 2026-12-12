# asm662 - OKI 66201/66207/66301 assembler
# Needs: a C11/C++11 compiler, bison (3.x) and perl.  flex is no longer used.

CC     ?= cc
CXX    ?= c++
PERL   ?= perl
BISON  ?= bison

CFLAGS   ?= -O2 -g
CXXFLAGS ?= -O2 -g
WARN      = -Wall -Wextra -Wno-unused-parameter
override CFLAGS   += -std=c11 -D_DEFAULT_SOURCE $(WARN)
override CXXFLAGS += -std=c++11 $(WARN)

OBJS = main.o lexer.o parser.o sym.o
GEN  = opcode_kw.h tokens.y instrs.y asm662.y parser.c parser.h

asm662: $(OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(OBJS)

# opcode tables generated from the shared opcode description
opcode_kw.h tokens.y instrs.y: gen_opcode.pl ../66207.op
	$(PERL) gen_opcode.pl

asm662.y: asm662_1.y tokens.y asm662_2.y instrs.y
	cat asm662_1.y tokens.y asm662_2.y instrs.y > $@

parser.c parser.h: asm662.y
	$(BISON) -Wno-yacc -d -o parser.c asm662.y

# the generated parser has a huge action table; warnings there are noise
parser.o: parser.c asm662.h
	$(CC) $(CFLAGS) -Wno-unused-but-set-variable -c -o $@ parser.c

main.o: main.c asm662.h ../66207_regs.h ../66911_regs.h ../version.h
	$(CC) $(CFLAGS) -c -o $@ main.c

lexer.o: lexer.c asm662.h parser.h opcode_kw.h
	$(CC) $(CFLAGS) -c -o $@ lexer.c

sym.o: sym.cpp asm662.h
	$(CXX) $(CXXFLAGS) -c -o $@ sym.cpp

# build id for -V: git describe of the checkout ("dev" outside git);
# version.h is rewritten only when the id changes
GITREV := $(shell git describe --always --dirty 2>/dev/null || echo dev)
../version.h: FORCE
	@echo '#define OKI66K_VERSION "$(GITREV)"' > $@.tmp
	@cmp -s $@.tmp $@ || mv $@.tmp $@
	@rm -f $@.tmp

clean:
	rm -f asm662 $(OBJS) $(GEN) ../version.h

.PHONY: clean FORCE
