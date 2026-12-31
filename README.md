[![DOI](https://zenodo.org/badge/github/1519477685.svg)](https://doi.org/10.5281/zenodo.25836080)
# HPQC-KE/768 — Hybrid Post-Quantum Key Exchange for AUTOSAR SecOC over CAN FD

A hybrid post-quantum key-exchange protocol for in-vehicle authentication (AUTOSAR SecOC)
over CAN FD, combining **X25519** (RFC 7748) and **ML-KEM-768** (FIPS 203), with
pre-shared-key authentication and machine-checked symbolic security models.

This repository contains the protocol specification, two independent formal models
(Tamarin and ProVerif), and the computational argument for the hybrid-robustness claim.

## Contents

| File | What it is |
|---|---|
| `hpqc_ke_768_paper_draft.md` | Consolidated English pre-print draft (spec + verification summary + combiner security) — the publication front-end |
| `hpqc-canfd-keyexchange.md` | Protocol specification: messages, key schedule, ISO-TP mapping, security goals, limitations |
| `hpqc-combiner-security.md` | Computational (dual-PRF / ROM) argument for the hybrid-robustness claim, with references |
| `hpqc_ke_768.spthy` | Tamarin model: secrecy, PFS, two-directional injective agreement |
| `hpqc_ke_768.pv` | ProVerif model: independent secrecy cross-check + identity-bound agreement |
| `Makefile` | Runs both provers and captures `logs/` |
| `logs/` | Verification output (`env.txt`, `proverif_result.log`, `tamarin_result.log`) from the run below |

## Reproducing the verification

Prerequisites (macOS / Apple Silicon):

```bash
brew install tamarin-prover/tap/tamarin-prover
brew install opam && opam init -y && eval $(opam env) && opam install -y proverif
```

Then:

```bash
make            # runs both provers, writes logs/env.txt, logs/proverif_result.log, logs/tamarin_result.log
```

Expected results:

- **ProVerif:** `RESULT not attacker(probeG[]) is true` and `... probeE[] ... is true` (session-key secrecy),
  and both injective-agreement queries `true`.
- **Tamarin:** every lemma reported `verified`
  (`executable`, `secrecy_master_no_reveal`, `pfs`, `secrecy_master_GW_no_reveal`, `pfs_GW`,
  `injective_agreement_GW`, `injective_agreement_ECU`).

If Tamarin's backward search stalls, re-run with an oracle (see the header of `hpqc_ke_768.spthy`).

## What is proven, and what is not

**Proven (symbolic, Dolev–Yao, crypto assumed ideal):** session-key secrecy; perfect forward
secrecy against later identity-key compromise; two-directional injective agreement
(mutual authentication, replay/MITM resistance), including agreement on the negotiated suite.

**Argued computationally (not symbolic):** hybrid robustness — the session key stays secret if
*either* X25519 *or* ML-KEM-768 remains secure. See `hpqc-combiner-security.md`.

**Open / future work:** the combiner choice (current KMAC256 construction with a ROM argument,
vs. adopting the peer-reviewed **X-Wing** combiner); on-target timing measurements
(STM32H7/G4 native FDCAN, or MCP2518FD); and ML-KEM implicit-rejection / full multi-suite
downgrade modelling.

## Status

**Symbolic security verified locally** (see `logs/`):

- **Tamarin 1.12.0** (Maude 3.5.1): all 7 lemmas `verified`, clean wellformedness check.
- **ProVerif 2.05**: all 4 queries `true`.

The computational hybrid-robustness argument is in `hpqc-combiner-security.md`.

## License

Code and models (`*.spthy`, `*.pv`, `Makefile`): **Apache-2.0** (see `LICENSE`).
Documentation (the `*.md` specification and paper draft): **CC BY 4.0**.

## Citation

Archived on Zenodo for a DOI; cite that DOI from the ePrint/arXiv version.
Primitive and combiner references are listed in `hpqc-combiner-security.md`.
