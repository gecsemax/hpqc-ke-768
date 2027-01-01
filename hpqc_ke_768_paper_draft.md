# HPQC-KE/768: A Hybrid Post-Quantum Key Exchange Protocol for AUTOSAR SecOC over CAN FD

**Status:** v1.0 — symbolic verification complete (Tamarin 7/7, ProVerif 4/4); archived on Zenodo
**Author:** Max Gecse — BlackAnalytica Research (independent researcher), blackanalytica.com
**Contact:** ietf@blackanalytica.com · ORCID 0009-0008-3294-1119 · github.com/gecsemax
**Artifacts:** `hpqc_ke_768.spthy` (Tamarin), `hpqc_ke_768.pv` (ProVerif), `Makefile`
**Repository:** https://github.com/gecsemax/hpqc-ke-768 · **Zenodo DOI:** 10.5281/zenodo.25836081

## Abstract

Securing in-vehicle Controller Area Network with Flexible Data-Rate (CAN FD) buses under AUTOSAR
SecOC requires lightweight, low-latency key establishment. Transitioning to post-quantum cryptography
(PQC) here is hard: the 64-byte frame payload and tight boot-time budgets make multi-kilobyte
post-quantum signatures (e.g. ML-DSA) impractical for routine handshakes. This paper specifies
**HPQC-KE/768**, a three-message hybrid key exchange for AUTOSAR SecOC over ISO-TP / CAN FD. It
combines X25519 (RFC 7748) and ML-KEM-768 (FIPS 203) via KMAC256 (NIST SP 800-185), authenticating
the zonal Gateway (GW) and ECU with a pre-shared 256-bit symmetric identity key `K_ID` provisioned
inside EVITA Medium/Full HSMs. The contribution is one of engineering and formal analysis rather than
a new primitive: we show how standard hybrid post-quantum primitives can be fitted to the bandwidth
and timing constraints of an automotive bus by replacing heavy post-quantum signatures with a
hardware-bound symmetric identity key, and we verify the resulting protocol with two independent
machine-checked symbolic models. Using Tamarin and ProVerif, we establish session-key secrecy, mutual
injective agreement (including suite integrity), and perfect forward secrecy (PFS) against late `K_ID`
compromise. We then give the computational hybrid-robustness argument for the combiner in the Random
Oracle Model, outline standard-model options (dual-PRF / X-Wing), and document the remaining
limitations transparently.

**Keywords:** automotive security, AUTOSAR SecOC, CAN FD, post-quantum cryptography, hybrid KEM,
ML-KEM, X25519, formal verification, Tamarin, ProVerif.

## 1. Introduction & Motivation

Modern architectures rely on zonal gateways talking to ECUs over CAN FD (64-byte payload). AUTOSAR
SecOC protects runtime traffic with truncated CMAC-AES128 tags and freshness values, which presuppose
a securely established symmetric session key `K_SecOC`. Hybrid PQC key exchanges (as in TLS 1.3)
address "harvest now, decrypt later", but porting them to CAN FD faces two obstacles:

1. **Bandwidth and fragmentation** — large certificate chains and PQ signatures cause severe ISO-TP
   fragmentation.
2. **Latency budgets** — the cold-boot phase (<50 ms) cannot absorb heavy asymmetric handshakes; key
   establishment must run in the warm window (50–500 ms) without blocking safety-critical CAN traffic.

HPQC-KE/768 avoids PQ signatures entirely by using the vehicle's existing hardware-bound symmetric
identity key `K_ID` for implicit authentication via KMAC256, plus explicit key-confirmation MACs.
This work is defensive: it designs and analyses a key-establishment mechanism, not an attack.

## 2. Threat Model & Security Goals

A Dolev–Yao attacker on the internal CAN FD bus can eavesdrop, drop, modify, replay and inject frames.
GW and ECU sit inside an EVITA Medium/Full HSM boundary; `K_ID` is provisioned at manufacture.

- **Session-key secrecy.** `K_master` and its children (`K_SecOC`, `FV_epoch`) stay confidential.
- **Mutual authentication & injective agreement.** Both parties agree on the same `K_master`,
  transcript `τ` and suite, in both directions — no MITM, no replay.
- **Suite integrity.** `SUITE` is bound into `τ`. (Full multi-suite downgrade resistance needs
  multiple suites modelled; see §7.)
- **Perfect forward secrecy.** Compromise of `K_ID` after a completed session does not expose past
  `K_master` values, provided ephemeral secrets are erased.
- **Hybrid robustness.** `K_master` stays indistinguishable from random as long as at least one of
  X25519 or ML-KEM-768 is secure (a computational property; see §6).

## 3. Protocol Specification

### 3.1 Notation and sizes

| Element | Size (B) | Description |
|---|---|---|
| `SUITE` | 8 | Fixed on-wire id: `0x01 ‖ "HPQC768"` |
| `X`, `Y`, `ss_cl` | 32 | X25519 ephemeral public keys and shared secret |
| `ek_G` | 1184 | ML-KEM-768 ephemeral encapsulation key |
| `ct` | 1088 | ML-KEM-768 ciphertext |
| `ss_pq` | 32 | ML-KEM-768 shared secret |
| `N_G`, `N_E` | 16 | Random nonces |
| `MAC_E`, `MAC_G` | 16 | Key-confirmation MAC tags |

### 3.2 Handshake (3 messages)

```
GW (initiator)                                               ECU (responder)
 | x, X=x·G ; (dk_G, ek_G) ; N_G                               |
 | M1 = SUITE ‖ N_G ‖ X ‖ ek_G                                 |
 | ----------------------------------------------------------> |  (1240 B)
 |                                               y, Y=y·G ; N_E |
 |                                   (ct, ss_pq) ← Encaps(ek_G) |
 |                                   ss_cl ← X25519(y, X)       |
 | M2 = N_E ‖ Y ‖ ct ‖ MAC_E                                   |
 | <---------------------------------------------------------- |  (1152 B)
 | ss_pq ← Decaps(dk_G, ct) ; ss_cl ← X25519(x, Y)             |
 | verify MAC_E                                                |
 | M3 = MAC_G                                                  |
 | ----------------------------------------------------------> |  (16 B)
 |                                               verify MAC_G  |
```

### 3.3 Transcript and key derivation (both parties compute identically)

```
τ        = SHA3-256( SUITE ‖ N_G ‖ X ‖ ek_G ‖ N_E ‖ Y ‖ ct )
K_master = KMAC256( K_ID, ss_cl ‖ ss_pq ‖ τ,  L=256, S="HPQC-KE/768 master" )
K_conf   = KMAC256( K_master, "",        L=256, S="confirm"   )
K_SecOC  = KMAC256( K_master, "",        L=128, S="SecOC-MAC" )
FV_epoch = KMAC256( K_master, N_G ‖ N_E, L=64,  S="FV-epoch"  )
MAC_E    = KMAC256( K_conf, "ECU" ‖ τ,  L=128, S="kc" )
MAC_G    = KMAC256( K_conf, "GW"  ‖ τ,  L=128, S="kc" )
```

All fields fixed-length, big-endian; `SUITE[0] = 0x01`. `K_ID` enters as the KMAC key (implicit
authentication); the two MACs give key confirmation. `K_SecOC` and `FV_epoch` are one-way KDF children
of `K_master`, so their secrecy reduces to that of `K_master`.

## 4. ISO-TP Mapping on CAN FD & Timing

ISO 15765-2 over 64-byte CAN FD frames: FirstFrame PCI = 2 B (62 data bytes); ConsecutiveFrame PCI =
1 B (63 data bytes).

| Message | Byte composition | Total | ISO-TP frames |
|---|---|---|---|
| M1 | `SUITE(8) ‖ N_G(16) ‖ X(32) ‖ ek_G(1184)` | 1240 B | 1 FF + 19 CF = 20 |
| M2 | `N_E(16) ‖ Y(32) ‖ ct(1088) ‖ MAC_E(16)` | 1152 B | 1 FF + 18 CF = 19 |
| M3 | `MAC_G(16)` | 16 B | 1 SingleFrame = 1 |

At a 2 Mbit/s data phase, raw transport is ≈12–14 ms (calculated, 500 kbit/s arbitration phase, excluding FlowControl jitter). Cryptographic
execution (ML-KEM-768 keygen/encaps/decaps and X25519) dominates the critical path, so the handshake
is scheduled in the 50–500 ms warm window; cold boot (<50 ms) relies on a cached `K_boot`, and the
handshake never blocks safety-critical CAN traffic. **On-target figures are order-of-magnitude;
measurements are future work (§7).**

## 5. Formal Verification (Symbolic Analysis)

Two independent tools in the Dolev–Yao model: Tamarin (`hpqc_ke_768.spthy`) and ProVerif
(`hpqc_ke_768.pv`). X25519 is encoded via standard Diffie–Hellman equational theory, ML-KEM-768 is
idealised as PKE encapsulation of a fresh secret (`aenc`/`adec`), and `kdf`/`mac` are abstract.

### 5.1 Summary of results

Reproduce with `make`; full logs are in `logs/` in the repository.

| Tool / version | Lemma / query | Property | Result |
|---|---|---|---|
| Tamarin 1.12.0 | `executable` | sanity trace exists | **verified** (12 steps) |
| Tamarin 1.12.0 | `secrecy_master_no_reveal` | ECU-side `K_master` secrecy | **verified** (12 steps) |
| Tamarin 1.12.0 | `secrecy_master_GW_no_reveal` | GW-side `K_master` secrecy | **verified** (5 steps) |
| Tamarin 1.12.0 | `pfs` / `pfs_GW` | PFS after late `RevealKID` | **verified** (31 / 10 steps) |
| Tamarin 1.12.0 | `injective_agreement_GW` | mutual auth & replay (ECU→GW) | **verified** (17 steps) |
| Tamarin 1.12.0 | `injective_agreement_ECU` | mutual auth & replay (GW→ECU) | **verified** (30 steps) |
| ProVerif 2.05 | `attacker(probeG)` / `attacker(probeE)` | `K_SecOC` secrecy (both sides) | **true** (not derivable) |
| ProVerif 2.05 | `inj-event(GWCommit)` / `inj-event(ECUCommit)` | bidirectional injective agreement w/ identities | **true** |

Environment: macOS (Apple Silicon); Tamarin-prover 1.12.0, Maude 3.5.1; ProVerif 2.05. All seven Tamarin lemmas verified (≈2 s) and all four ProVerif queries `true`.

### 5.2 Exact PFS & KCI interpretation

A passive recorder sees `X, ek_G, Y, ct, N_G, N_E, SUITE` and can compute `τ`. Recovering `K_master`
needs **both** ephemeral secrets (`ss_cl` and `ss_pq`). Hence leaking `K_ID` alone does not compromise
past sessions — **PFS holds** — unless ephemerals are retained or both X25519 and ML-KEM are broken.
Conversely, because `K_ID` is symmetric, a compromised `K_ID` enables active impersonation / KCI — an
inherent property of PSK authentication, mitigated by HSM storage.

### 5.3 Symbolic modelling scope & limitations

- **Half-duplex commit.** GW commits on verifying M2 (before emitting M3); ECU commits on verifying M3.
- **ML-KEM idealisation.** `aenc`/`adec` does not capture FIPS 203 IND-CCA2 nuances or implicit rejection.
- **Suite downgrade.** The models verify SUITE integrity (`if suite2 = suite` in ProVerif; bound into `τ` in Tamarin), not multi-suite negotiation downgrade.
- **Out of scope.** `FV_epoch` (a KDF child of `K_master`), a ProVerif PFS/key-reveal phase, and multi-party key tables with dishonest peers.

## 6. Computational Security of the Hybrid Combiner

Symbolic tools treat primitives as ideal and cannot express the "one primitive breaks" scenario.

### 6.1 Random Oracle Model argument

Modelling KMAC256 (cSHAKE/KECCAK sponge) as a random oracle over its full input
`(K_ID, ss_cl ‖ ss_pq ‖ τ)`, the adversary distinguishes `K_master` from uniform only by querying the
RO at that exact point. As long as either `ss_cl` or `ss_pq` keeps sufficient min-entropy unknown to
the adversary, that point is unpredictable, yielding the "one-is-enough" hybrid robustness in the ROM.

### 6.2 Standard model & X-Wing path

Avoiding the ROM requires `K_master` to stay pseudorandom when keyed through a substring of the KMAC
message input (a dual-PRF / swap-PRF or split-key PRF assumption). Since dual-PRF analyses mainly
target HMAC rather than KECCAK/KMAC, a clean alternative for a future revision is adopting **X-Wing**
(Barbosa et al., IACR CiC 2024), whose primitives are exactly X25519 + ML-KEM-768:

```
ss_hybrid = X-Wing.Combine(ss_cl, ss_pq, ct_x25519, pk_x25519)
K_master  = KMAC256( K_ID, ss_hybrid ‖ τ, L=256, S="HPQC-KE/768 master" )
```

X-Wing is proven IND-CCA secure if either X25519 or ML-KEM-768 is secure, and is **not** an
authenticated KEM — the `K_ID` layer provides authentication. X-Wing uses DHKEM(X25519) rather than
plain ephemeral–ephemeral ECDH, so integrating it requires a minor structural refactor of the
classical component. **The combiner choice — current KMAC256 construction with the ROM argument, vs.
X-Wing — is a design decision to fix before submission.**

## 7. Future Work & Conclusion

HPQC-KE/768 shows that hybrid PQ key establishment (X25519 + ML-KEM-768) fits ISO-TP / CAN FD
constraints (20 + 19 + 1 frames) by replacing heavy PQ signatures with an HSM-bound symmetric identity
key. Planned work: (1) hardware benchmarks on automotive MCUs (STM32H7/G4 with FDCAN, or EVITA HSMs);
(2) a computational proof in CryptoVerif or EasyCrypt; (3) refactoring the combiner around X-Wing;
(4) extending the symbolic models to multi-suite downgrade and dishonest peers.

## References

1. NIST. **FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard.** 2024.
2. A. Langley, M. Hamburg, S. Turner. **RFC 7748 — Elliptic Curves for Security (X25519).** IETF, 2016.
3. J. Kelsey, S. Chang, R. Perlner. **NIST SP 800-185 — SHA-3 Derived Functions (cSHAKE, KMAC, …).** 2016.
4. E. Barker et al. **NIST SP 800-56C Rev. 2 — Recommendation for Key-Derivation Methods.** 2020.
5. F. Giacon, F. Heuer, B. Poettering. **KEM Combiners.** PKC 2018 (ePrint 2018/024).
6. N. Bindel, J. Brendel, M. Fischlin, B. Goncalves, D. Stebila. **Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange.** PQCrypto 2019.
7. M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan. **X-Wing: The Hybrid KEM You've Been Looking For.** IACR CiC, Vol. 1, No. 1, 2024 (ePrint 2024/039).
8. M. Backendal, M. Bellare, F. Günther, M. Scarlata. **When Messages are Keys: Is HMAC a dual-PRF?** CRYPTO 2023 (ePrint 2023/861).
9. M. Bellare. **New Proofs for NMAC and HMAC: Security without Collision-Resistance.** CRYPTO 2006 (ePrint 2006/043).
10. L. Millerjord, D. Stebila, C. Steckel. **Split-key PRFs and Extended Hybrid Security for KEM Combiners.** IACR CiC, Vol. 2, No. 4.
11. D. Stebila, S. Fluhrer, S. Gueron. **Hybrid key exchange in TLS 1.3.** IETF Internet-Draft (draft-ietf-tls-hybrid-design).
