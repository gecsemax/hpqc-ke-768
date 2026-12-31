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
| `logs/` | Verification output (`env.txt`,
