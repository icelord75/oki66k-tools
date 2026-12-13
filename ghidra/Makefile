# Ghidra processor module OKI66911 (OKI M66911, Honda P13).
#
#   make specs     generate .slaspec/.pspec from ../src (needs python3 only)
#   make check     fail if the committed specs are older than ../src
#   make sla       compile SLEIGH (needs Ghidra and a JDK 21)
#   make install   copy the module into $(GHIDRA)/Ghidra/Processors
#   make smoke     headless test on test/smoke.asm (both language variants)
#   make rom ROM=../../ROM/P13.bin [SYM=../../P13.sym] [OUT=dir]
#                  ROM, SYM and OUT may be absolute paths with spaces
#                  headless import, DD after calls, LRB/USP values, symbols,
#                  all.c, comparison with dasm662
#   make dist      release/oki66k-tools-ghidra-<commit>-ghidra<ver>.zip
#
# GHIDRA defaults to ~/opt/ghidra_12.1.2_PUBLIC; PROJ is where Ghidra
# projects go (keep it out of synced folders: Ghidra lock files).

GHIDRA     ?= $(HOME)/opt/ghidra_12.1.2_PUBLIC
GHIDRA_VER ?= 12.1.2
PROJ       ?= $(HOME)/ghidra-projects
LANGVAR    ?= p13
ROM        ?= ../../ROM/P13.bin
SYM        ?=
OUT        ?=
# empty OUT means out/<ROM file name without extension>
PY         ?= python3 -I

SRC     := ../src
LANG    := OKI66911/data/languages
VERSION := $(shell git describe --always --dirty 2>/dev/null || echo dev)
HEADLESS ?= "$(GHIDRA)/support/analyzeHeadless"
SLEIGH   ?= "$(GHIDRA)/support/sleigh"
SCRIPTS  = -scriptPath "$(CURDIR)/OKI66911/ghidra_scripts;$(CURDIR)/test"
ASM662  := $(SRC)/asm/asm662
DASM662 := $(SRC)/dasm/dasm662
DIST    := ../release/oki66k-tools-ghidra-$(VERSION)-ghidra$(GHIDRA_VER).zip

SPECS := $(LANG)/oki66911.slaspec $(LANG)/oki66911.pspec

all: specs

specs: $(SPECS)

$(LANG)/oki66911.slaspec: tools/gen_sleigh.py $(SRC)/66207.op
	$(PY) tools/gen_sleigh.py $(SRC)/66207.op $@

$(LANG)/oki66911.pspec: tools/gen_pspec.py $(SRC)/66911_regs.h
	$(PY) tools/gen_pspec.py 66911 $(SRC)/66911_regs.h $@

# regenerate into a temp dir and compare with the committed files
check:
	@t=$$(mktemp -d) && \
	$(PY) tools/gen_sleigh.py $(SRC)/66207.op $$t/oki66911.slaspec 2>/dev/null && \
	$(PY) tools/gen_pspec.py 66911 $(SRC)/66911_regs.h $$t/oki66911.pspec 2>/dev/null && \
	if cmp -s $$t/oki66911.slaspec $(LANG)/oki66911.slaspec && \
	   cmp -s $$t/oki66911.pspec $(LANG)/oki66911.pspec; then \
		echo "specs up to date"; rm -rf $$t; \
	else \
		echo "specs are stale: run 'make specs' and commit"; rm -rf $$t; exit 1; \
	fi

sla: specs
	@# oki66911_p13.slaspec includes oki66911.slaspec; sleigh -a only looks at
	@# the date of each slaspec itself, so drop a .sla older than the generated one
	@for f in $(LANG)/*.sla; do [ $$f -nt $(LANG)/oki66911.slaspec ] || rm -f $$f; done
	$(SLEIGH) -a $(LANG) 2>&1 | tee sleigh.log
	@! grep -E '^ERROR|No output produced' sleigh.log
	@test -f $(LANG)/oki66911.sla && test -f $(LANG)/oki66911_p13.sla
	@rm -f sleigh.log

install: sla
	rm -rf "$(GHIDRA)/Ghidra/Processors/OKI66911"
	mkdir -p "$(GHIDRA)/Ghidra/Processors/OKI66911"
	cp -r OKI66911/Module.manifest OKI66911/data OKI66911/ghidra_scripts "$(GHIDRA)/Ghidra/Processors/OKI66911/"
	@echo "installed into $(GHIDRA)/Ghidra/Processors/OKI66911 (restart Ghidra)"

test/smoke.bin: test/smoke.asm $(ASM662)
	$(ASM662) -m 66911 test/smoke.asm $@

smoke: install test/smoke.bin
	@rm -rf smoke-proj && mkdir smoke-proj
	@for v in p13 default; do \
	  $(HEADLESS) smoke-proj smoke_$$v -import test/smoke.bin \
	    -loader BinaryLoader -loader-baseAddr 0 \
	    -processor OKI:66911:LE:16:$$v -cspec default $(SCRIPTS) \
	    -preScript SeedVectors.java -postScript SmokeTest.java $$v \
	    -deleteProject > smoke-$$v.log 2>&1; \
	  grep -E 'ok   -|FAIL -|SMOKE' smoke-$$v.log | sed 's/^.*> //; s/ (GhidraScript) *$$//'; \
	  ! grep -E 'SCRIPT ERROR|error:' smoke-$$v.log || exit 1; \
	  grep -q 'SMOKE OK' smoke-$$v.log || { echo "see smoke-$$v.log"; exit 1; }; \
	done
	@rm -rf smoke-proj smoke-*.log

# full import of a ROM: vectors, symbols, decompiled C, comparison with dasm662.
# Paths are handled in the shell, not with make functions: $(notdir) and
# $(abspath) split on spaces, and ROM/SYM often live in "P13 ECU".
rom: install
	@test -f "$(ROM)" || { echo "ROM not found: $(ROM)"; exit 1; }
	@if [ -n "$(SYM)" ] && [ ! -f "$(SYM)" ]; then echo "SYM not found: $(SYM)"; exit 1; fi
	@set -e; \
	name=$$(basename "$(ROM)"); name=$${name%.*}; \
	out="$(OUT)"; out=$${out:-out/$$name}; \
	mkdir -p "$$out" "$(PROJ)"; out=$$(cd "$$out" && pwd); \
	rom=$$(realpath -- "$(ROM)"); \
	set --; \
	if [ -n "$(SYM)" ]; then set -- -postScript ImportSym.java "$$(realpath -- "$(SYM)")"; fi; \
	echo "headless: $$rom -> $(PROJ)/$$name, output in $$out"; \
	$(HEADLESS) "$(PROJ)" "$$name" -import "$$rom" -overwrite \
	  -loader BinaryLoader -loader-baseAddr 0 \
	  -processor OKI:66911:LE:16:$(LANGVAR) -cspec default $(SCRIPTS) \
	  -preScript SeedVectors.java \
	  $(if $(filter p13,$(LANGVAR)),-preScript P13Fixups.java) \
	  -postScript PropagateDD.java \
	  -postScript PropagateLRB.java \
	  "$$@" \
	  -postScript DumpInsns.java "$$out/ghidra_insns.txt" \
	  -postScript ExportC.java "$$out" > "$$out/headless.log" 2>&1; \
	grep -E 'seeded|P13Fixups|PropagateDD|PropagateLRB|ImportSym|DumpInsns|EXPORT' "$$out/headless.log" | sed 's/^.*> //; s/ (GhidraScript) *$$//'; \
	if grep -E 'SCRIPT ERROR|error:' "$$out/headless.log"; then exit 1; fi; \
	$(DASM662) -m 66911 "$$rom" "$$out/dasm662.lst"; \
	$(PY) tools/compare_dasm.py "$$out/dasm662.lst" "$$out/ghidra_insns.txt" | tee "$$out/compare.txt"

dist: sla
	@mkdir -p ../release
	rm -f "$(DIST)"
	zip -r -X "$(DIST)" OKI66911 -x '*.bak-*'
	cd ../release && sha256sum $(notdir $(DIST)) > $(notdir $(DIST)).sha256
	@echo "$(DIST)"

clean:
	rm -f $(LANG)/*.sla test/smoke.bin sleigh.log smoke-*.log
	rm -rf smoke-proj out
	find OKI66911 -name '*.class' -delete

.PHONY: all specs check sla install smoke rom dist clean
