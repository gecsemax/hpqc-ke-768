# Key schedule: what is proved and how

    ss        = X-Wing shared secret
    K_master  = KMAC(K_ID, tau; "auth") XOR KMAC(ss, tau; "kem")
    child_i   = KMAC(K_master, ""; label_i)

**Change from section 6.2 of the v1 preprint.** The preprint proposed `KMAC(K_ID, ss || tau)`. If `K_ID`
leaks, the only secret left is inside the KMAC *message*, so a standard-model proof needs a dual-PRF
assumption that is not established for KMAC. With the XOR form every secret is a KMAC *key*. The cost is one more KMAC call.

**Theorem** (`session_keys_indist`, machine-checked). For an attacker A who sees the KEM public key and
ciphertext, chooses `K_ID` and `tau`, and then asks for derived keys:

    |Pr[A: real keys] - Pr[A: random keys]| <= Adv_KEM^IND-CPA(B1) + Adv_KMAC^PRF(B2) + Adv_KMAC^PRF(B3)

Hops: (1) replace `ss` by a random key (KEM); (2) replace `KMAC(ss, .)` by a random function, so `K_master`
is uniform whatever is XORed to it; (3) replace `KMAC(K_master, .)` by a random function.

`split_key_prf` shows, tightly and for many queries, that the XOR combiner is a PRF if one key is secret and
the other is chosen by the attacker. It is instantiated in both directions, so `K_ID` also protects the keys
if the KEM is broken completely.

**Premises, not proved here:** X-Wing is secure if X25519 or ML-KEM-768 is (ePrint 2024/039); KMAC256 is a PRF.
**Open:** many sessions, computational authentication, and a CryptoVerif model of the whole protocol.
