# A hibrid kombinátor biztonsága — dual-PRF / ROM érvelés

*(Beilleszthető szakasz a HPQC-KE/768 cikkbe, pl. §7 után vagy A. függelékként. A szimbolikus
modellek — Tamarin, ProVerif — a protokoll-logikát igazolják tökéletes kriptót feltételezve; ez a
szakasz a maradék, kizárólag **számítási** állítást fedi: a hibrid robusztusságot.)*

## A konstrukció

A munkamenet-mesterkulcs:

```
K_master = KMAC256( key = K_ID,  X = ss_cl ‖ ss_pq ‖ τ,  L = 256,  S = "HPQC-KE/768 master" )
```

ahol `ss_cl` az X25519 (RFC 7748) megosztott titka, `ss_pq` az ML-KEM-768 (FIPS 203) megosztott
titka, `τ` a kézfogás-transcript, `K_ID` az előre megosztott identitáskulcs, KMAC256 pedig a
KECCAK-alapú kulcsolt mód (NIST SP 800-185).

## A bizonyítandó állítás (hibrid robusztusság)

> **Cél.** `K_master` megkülönböztethetetlen a véletlentől egy (akár kvantum-) támadó számára, ha
> **legalább az egyik** összetevő megosztott titok — `ss_cl` **vagy** `ss_pq` — biztonságos marad,
> még akkor is, ha a másik primitív teljesen feltörik.

Ezt a szimbolikus eszközök **nem** adják meg, mert ott minden primitív ideális fekete doboz; az
„egyik feltörik" forgatókönyvet a Dolev–Yao modell nem tudja kifejezni. Az érvelés számítási.

## 1. érvelés — véletlen orákulum modell (a legegyszerűbb, a konstrukcióhoz illő)

Modellezzük a KMAC256-ot (a cSHAKE/KECCAK-szivacs alapján) véletlen orákulumként (RO) a teljes
bemenetén. A támadó akkor és csak akkor tudja `K_master` értékét kiszámítani, ha az RO-t pontosan a
`(K_ID, ss_cl ‖ ss_pq ‖ τ)` ponton lekérdezi. Ha **bármelyik** titok (`ss_cl` vagy `ss_pq`) elegendő
min-entrópiát hordoz és ismeretlen a támadó előtt, akkor a teljes bemeneti pont ismeretlen, így a
támadó az RO-t nem tudja a helyes ponton lekérdezni → `K_master` megkülönböztethetetlen a
véletlentől. Ez adja a kívánt „egyik elég" tulajdonságot.

Ez ugyanaz az érvelési séma, mint a konkatenáció-majd-hash típusú KEM-kombinátoroké és az X-Wing
ROM-eredményéé. **Ez a legtisztább út a jelenlegi konstrukcióhoz**, és egy mondatban rögzítendő, hogy
az eredmény a ROM-ban áll.

## 2. érvelés — standard modell (dual-PRF / split-key PRF), ha el akarod kerülni a ROM-ot

ROM nélkül a kulcskérdés, hogy a kombinátor **melyik bemenete van „kulcs" pozícióban**. A jelenlegi
elrendezésben `K_ID` a KMAC kulcsa, a titkok a *message* bemeneten vannak. Két forgatókönyv:

- **`ss_cl` törött, `ss_pq` biztonságos** (a fő PQ-eset): a támadó ismerheti `K_ID`-t és `ss_cl`-t; a
  pszeudovéletlenség ekkor azon múlik, hogy a KMAC **PRF marad-e a message-bemenetén keresztül
  kulcsolva** — ez a **swap-PRF / dual-PRF** tulajdonság.
- Mivel a titok a message-nek csak **részstringje** (`ss_cl ‖ ss_pq ‖ τ`), a tiszta standard-modell
  bizonyításhoz a kombinátort a **split-key PRF** szerkezet szerint érdemes átrendezni (Giacon–Heuer–
  Poettering, PKC 2018), ahol az összetevő titkok ténylegesen kulcsként lépnek be. A split-key PRF
  core-függvénnyel a kombinátor bizonyítottan CCA-biztos, ha legalább egy összetevő KEM biztonságos.

A dual-PRF feltevés nem ingyenes: a KMAC KECCAK-alapú, a dual-PRF irodalom zöme viszont HMAC-re szól
(Bellare, CRYPTO 2006; Backendal–Bellare–Günther–Scarlata, CRYPTO 2023 — utóbbi megmutatja, hogy a
HMAC swap-PRF biztonsága **feltételes**, egy „feasibility" kulcshalmaz-feltételhez kötött). KMAC-re a
tiszta út: vagy RO/szivacs-PRF modellben érvelsz (1. érvelés), vagy hivatkozol a szivacs-konstrukció
PRF-tulajdonságaira — és **egy mondatban jelzed**, hogy KMAC-specifikus dual-PRF analízis kevésbé
kidolgozott, mint a HMAC-é.

## Ajánlás — használd fel az X-Wing bizonyítását (a bizonyítási teher drasztikus csökkentése)

A primitíveid **pontosan** az X-Wing primitívei: X25519 + ML-KEM-768 (Barbosa és tsai., IACR CiC
2024, ePrint 2024/039). Az X-Wing egy lektorált, bizonyított hibrid KEM: megmutatják, hogy IND-CCA
biztonságos, **ha vagy az X25519, vagy az ML-KEM-768 biztonságos** (az első eredmény ROM-ban, a
második standard modellben, SHA3-256-ot PRF-ként használva). Ez pont a te „egyik elég" állításod.

Javasolt átstrukturálás, ami a bizonyítást két, egymástól független, már megoldott részre bontja:

```
ss_hybrid = X-Wing.Combine(ss_cl, ss_pq, ct_x25519, pk_x25519)     // X-Wing bizonyítás fedi
K_master  = KMAC256( key = K_ID, X = ss_hybrid ‖ τ, L = 256, S = "HPQC-KE/768 master" )
```

Ekkor:

1. **Hibrid robusztusság** → az X-Wing bizonyításából jön (nem kell újra bizonyítanod).
2. **Hitelesítés + visszajátszás-ellenállás** → a `K_ID`-kulcsolt KMAC + a kulcsmegerősítő MAC-ok, amit a Tamarin/ProVerif modell már lefed.
3. **A végső kulcsszármaztatás** → KMAC mint (dual-)PRF a `ss_hybrid`-ból.

Fontos megszorítás, amit jelezni kell: **az X-Wing nem hitelesített KEM** (RFC 9180 értelemben). A
hitelesítést a te `K_ID`-rétegednek kell adnia — ami pont illeszkedik a tervhez, és tisztán
szétválasztja a felelősségeket.

Megfeleltetési megjegyzés: az X-Wing a klasszikus részt **DHKEM(X25519)**-ként használja (KEM), míg a
jelenlegi protokollod efemer–efemer sima ECDH-t végez. Az X-Wing beépítése tehát az X25519-oldal kis
átstrukturálását igényli (DHKEM-alak), nem puszta átcímkézést; a `ct_x25519` / `pk_x25519` X-Wing-
bemenetek a DHKEM-alakból származnak, nem közvetlenül a mostani `X` / `Y` efemer kulcsokból. Így a cikk nem egy saját, bizonyítatlan kombinátort véd, hanem egy
vetett konstrukciót épít be, és csak a ráépített hitelesítést + KDF-kötést kell megindokolnod.

## Mi marad bizonyítandó (proof obligation, őszintén)

- Ha a jelenlegi (nem X-Wing) kombinátort tartod: a ROM-érvelés (1.) formálisan, vagy a split-key PRF átrendezés (2.) a standard modellhez.
- Ha az X-Wing-et beépíted: csak a `K_ID ‖ τ` hitelesített származtatás (dual-PRF/KDF) érvelése, plusz a kompozíció (hibrid KEM ⊕ szimbolikusan igazolt AKE-réteg) helyességének egy mondatos indoklása.
- Mindkét esetben: a `K_SecOC`/`FV_epoch` gyermekkulcsok a `K_master` KDF-képei, titkosságuk PRF-redukcióval öröklődik.

---

## Hivatkozások

1. NIST. **FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard.** 2024.
2. A. Langley, M. Hamburg, S. Turner. **RFC 7748 — Elliptic Curves for Security (X25519).** IETF, 2016.
3. J. Kelsey, S. Chang, R. Perlner. **NIST SP 800-185 — SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, ParallelHash.** 2016.
4. E. Barker és tsai. **NIST SP 800-56C Rev. 2 — Recommendation for Key-Derivation Methods in Key-Establishment Schemes.** 2020.
5. F. Giacon, F. Heuer, B. Poettering. **KEM Combiners.** PKC 2018, LNCS 10769, 190–218. IACR ePrint 2018/024.
6. N. Bindel, J. Brendel, M. Fischlin, B. Goncalves, D. Stebila. **Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange.** PQCrypto 2019.
7. M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan. **X-Wing: The Hybrid KEM You've Been Looking For.** IACR Communications in Cryptology, Vol. 1, No. 1, 2024. IACR ePrint 2024/039.
8. M. Backendal, M. Bellare, F. Günther, M. Scarlata. **When Messages are Keys: Is HMAC a dual-PRF?** CRYPTO 2023. IACR ePrint 2023/861.
9. M. Bellare. **New Proofs for NMAC and HMAC: Security without Collision-Resistance.** CRYPTO 2006. IACR ePrint 2006/043.
10. L. Millerjord, D. Stebila, C. Steckel. **Split-key PRFs and Extended Hybrid Security for KEM Combiners.** IACR Communications in Cryptology, Vol. 2, No. 4.
11. D. Stebila, S. Fluhrer, S. Gueron. **Hybrid key exchange in TLS 1.3.** IETF Internet-Draft (draft-ietf-tls-hybrid-design).
