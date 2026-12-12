# dasm662 - OKI 66201/66207/66301 disassembler
# Needs: a C11/C++11 compiler and perl.

CC     ?= cc
CXX    ?= c++
PERL   ?= perl

CFLAGS   ?= -O2 -g
CXXFLAGS ?= -O2 -g
WARN      = -Wall -Wextra -Wno-unused-parameter
override CFLAGS   += -std=c11 $(WARN)
override CXXFLAGS += -std=c++11 $(WARN)

OBJS = dasm.o dasmout.o op.o

dasm662: $(OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(OBJS)

op.c: ../66207.op opcode.pl
	$(PERL) opcode.pl > $@

op.o: op.c dasm.h
	$(CC) $(CFLAGS) -c -o $@ op.c

dasm.o: dasm.cpp dasm.h dasmq.h dasmout.h ../66207_regs.h ../66911_regs.h ../version.h
	$(CXX) $(CXXFLAGS) -c -o $@ dasm.cpp

dasmout.o: dasmout.cpp dasmout.h dasm.h
	$(CXX) $(CXXFLAGS) -c -o $@ dasmout.cpp

# build id for -V: git describe of the checkout ("dev" outside git);
# version.h is rewritten only when the id changes
GITREV := $(shell git describe --always --dirty 2>/dev/null || echo dev)
../version.h: FORCE
	@echo '#define OKI66K_VERSION "$(GITREV)"' > $@.tmp
	@cmp -s $@.tmp $@ || mv $@.tmp $@
	@rm -f $@.tmp

clean:
	rm -f dasm662 $(OBJS) ../version.h

.PHONY: clean FORCE
