# Quantum-safe keys on the existing CAN FD network

**The problem.** Vehicles built today stay on the road for 15 years or more. The keys that protect their internal
messages are often set up with methods that a future quantum computer could break. The common replacement,
post-quantum certificates, is too large for a CAN FD bus with 64-byte frames.

**The approach.** HPQC-KE/768 renews the message keys with a hybrid of a proven and a post-quantum method. It uses the secret
key that each control unit already keeps in its security module, so no certificates travel over the bus.

**What stays as it is:** wiring, CAN FD, AUTOSAR SecOC messages. **What changes:** control-unit software, and the key handling in production and workshop.

| Question | Answer today |
|---|---|
| Load on the bus | 40 frames per key renewal, about 13-16 ms at 2 Mbit/s (calculated) |
| Does driving traffic wait? | No. The renewal runs in the background; the old key stays valid until it is done |
| Memory in the control unit | about 24 KB working memory and up to 60 KB program memory (emulated Cortex-M4) |
| Replacing a control unit | new keys by an online or prefetched message; the old part becomes useless |

**Where the saving would come from.** If the security module can run the required hash function (SHA-3) in firmware, the change is a
software update and no new hardware is needed. This must be checked per control unit; older modules may not qualify. No cost figure is given, because none has been measured.

**Status.** Specification, open-source code and machine-checked proofs exist. Still missing: measurements on automotive chips, an independent security review, and a partner.

**Next step.** A pilot with one gateway and one control unit, to measure time, memory and effort.
