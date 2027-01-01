# HPQC-KE/768 version 2

Hybrid post-quantum key establishment for AUTOSAR SecOC over CAN FD: X-Wing (X25519 + ML-KEM-768),
authenticated with a pre-shared identity key. Research work; **not independently reviewed, not for production vehicles.**

| Folder | Content |
|---|---|
| `ietf/` | Specification as an Internet-Draft (`.xml` source, `.txt`, `.html`) |
| `impl/` | C99 reference implementation, tests, benchmarks |
| `proofs/` | EasyCrypt proof, three Tamarin models, logs |
| `docs/` | Combiner security, benchmark status, executive summary |

## Try it

```
cd impl
make test     # X-Wing draft vectors, 5 byte-exact sessions against a separate Python model, negative tests
make asan     # the same under AddressSanitizer and UBSan
make qemu     # the same on an emulated Cortex-M4 (arm-none-eabi-gcc, qemu-system-arm)
```

## What has been checked

| Claim | Evidence | Limits |
|---|---|---|
| Session keys look random if X-Wing is secure, even if `K_ID` is chosen by the attacker | `hpqc_v2_combiner.ec`, no axioms, no random oracle | one session; X-Wing and "KMAC is a PRF" are premises |
| Secrecy, mutual injective agreement, forward secrecy with one broken KEM component, no downgrade | `hpqc_v2_handshake.spthy`, 12 lemmas | ideal primitives; XOR is a free symbol |
| `K_ID` update is authentic and secret; no version rollback | `hpqc_v2_keyupdate.spthy`, `hpqc_v2_counter.spthy` | same |
| C code follows the specification | 3911 checks | no side-channel evaluation; no hardware run |

Tamarin was run as version 1.10.0 with Maude 3.2, which Tamarin reports as unsupported. Re-run with your
own 1.12.0 installation before citing the result: `cd proofs && make`.

## Third-party code
`impl/third_party/mlkem-native` (commit 5bf5679d, Apache-2.0 OR ISC OR MIT) and `monocypher`
(commit 00264d37, BSD-2-Clause OR CC0-1.0). Own code: Apache-2.0. Documentation: CC BY 4.0.
