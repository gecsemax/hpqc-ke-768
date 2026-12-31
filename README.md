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
| `logs/` | Verification output (produced by `make`; include before publishing) |

> Note on filenames: if your download tool added a `_2` / `_3` suffix, rename the files to the
> plain names above before committing — the models and docs reference each other by plain name.

## Reproducing the verification

Prerequisites (macOS / Apple Silicon):

```bash
brew install proverif tamarin-prover      # or: opam install proverif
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

**Open / future work:** a local prover run with logs attached (run `make`); the combiner choice
(current KMAC256 construction with a ROM argument, vs. adopting the peer-reviewed **X-Wing**
combiner); on-target timing measurements (STM32H7/G4 native FDCAN, or MCP2518FD); and ML-KEM
implicit-rejection / full multi-suite downgrade modelling.

## Status

Symbolic models and computational argument complete; **local verification run pending** — run
`make` and commit `logs/` before citing this as verified.

## License

Code and models (`*.spthy`, `*.pv`, `Makefile`): **Apache-2.0** (see `LICENSE`).
Documentation (the `*.md` specification and paper draft): **CC BY 4.0**.

## Citation

Archive on Zenodo for a DOI and cite that DOI from the ePrint/arXiv version.
Primitive and combiner references are listed in `hpqc-combiner-security.md`.
