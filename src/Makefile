# Builds asm662 (assembler) and dasm662 (disassembler).
# Requirements: C11/C++11 compiler (gcc/clang), bison 3.x, perl, make.

all: asm/asm662 dasm/dasm662

asm/asm662:
	$(MAKE) -C asm

dasm/dasm662:
	$(MAKE) -C dasm

clean:
	$(MAKE) -C asm clean
	$(MAKE) -C dasm clean

.PHONY: all clean asm/asm662 dasm/dasm662
