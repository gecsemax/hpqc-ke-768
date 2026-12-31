# HPQC-KE/768 — formal-verification reproduction
#
# Usage:
#   make            # run both provers, capture logs/
#   make proverif   # ProVerif only
#   make tamarin    # Tamarin only
#   make env        # record tool versions + OS into logs/env.txt
#   make clean      # remove logs/
#
# Prereqs (macOS / Apple Silicon):
#   brew install proverif tamarin-prover
# (or: opam install proverif ; see tamarin-prover.com for install)

TAMARIN  ?= tamarin-prover
PROVERIF ?= proverif
LOGS     := logs

.PHONY: all verify proverif tamarin env clean

all: verify

verify: env proverif tamarin
	@echo "----------------------------------------------------------------"
	@echo "Done. Results in $(LOGS)/ :"
	@echo "  env.txt              tool versions + OS"
	@echo "  proverif_result.log  expect: RESULT not attacker(probeG[]) is true, etc."
	@echo "  tamarin_result.log   expect: every lemma 'verified'"
	@echo "----------------------------------------------------------------"

$(LOGS):
	@mkdir -p $(LOGS)

env: | $(LOGS)
	@{ echo "# HPQC-KE/768 verification environment"; \
	   date -u; echo; \
	   echo "## OS"; uname -a; echo; \
	   echo "## tamarin-prover"; $(TAMARIN) --version 2>&1 | head -n 5 || true; echo; \
	   echo "## proverif"; ( $(PROVERIF) -help 2>&1 | head -n 1 || true ); \
	 } > $(LOGS)/env.txt
	@echo "wrote $(LOGS)/env.txt"

proverif: | $(LOGS)
	$(PROVERIF) hpqc_ke_768.pv 2>&1 | tee $(LOGS)/proverif_result.log

tamarin: | $(LOGS)
	$(TAMARIN) --prove --auto-sources hpqc_ke_768.spthy 2>&1 | tee $(LOGS)/tamarin_result.log

clean:
	rm -rf $(LOGS)
