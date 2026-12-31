# HPQC-KE/768 — Hibrid poszt-kvantum kulcscsere az AUTOSAR SecOC számára, CAN FD felett

**Állapot:** tervezet (rev. 3 — beépített review-javítások), formális verifikációra előkészítve
**Formális modellek:** `hpqc_ke_768.spthy` (Tamarin) és `hpqc_ke_768.pv` (ProVerif, titkosság-keresztellenőrzés)
**Szerepkörök:** Zonal Gateway (GW, iniciátor) ↔ ECU (válaszoló)
**Primitívek:** X25519 (RFC 7748) + ML-KEM-768 (FIPS 203), kombinátor KMAC256 (NIST SP 800-185)
**Hitelesítés:** előre megosztott 256 bites szimmetrikus identitáskulcs `K_ID` (nem PQ-aláírás)
**Transzport:** ISO-TP (ISO 15765-2) CAN FD felett (64 bájtos keretek)
**Futásidejű védelem:** AUTOSAR SecOC, CMAC-AES128 (64 bitre csonkolt MAC) + Freshness Value

> Alapdöntések (ha mást akarsz, cseréljük): a GW az iniciátor; a hitelesítés `K_ID`
> szimmetrikus kulccsal, hogy elkerüljük a többkilobájtos ML-DSA-aláírást; kombinátor KMAC256.

---

## 1. Fenyegetési modell és biztonsági célok

Dolev–Yao támadó a belső buszon: olvas, töröl, módosít, visszajátszik, befecskendez. A GW és az
ECU HSM-határon belül (EVITA Medium/Full), `K_ID` a HSM-ben, gyártáskor provisionálva.

1. **Munkamenetkulcs-titkosság.** `K_master` és a belőle származtatott kulcsok titkosak.
2. **Kölcsönös hitelesítés / injektív egyezés.** A GW és az ECU ugyanarra a `K_master`-re és `τ`-ra jut, kölcsönös kulcsmegerősítéssel; nincs MITM, nincs visszajátszás. **Mindkét irányban** bizonyítva.
3. **Mezőintegritás / downgrade.** A `SUITE` a `τ`-ba van kötve; a felek a futtatott suite-ra egyeznek meg. (Teljes, több-suite-os downgrade-bizonyítás több suite modellezését igényli — lásd 7.)
4. **Előretartó titkosság (PFS).** Lásd a pontos megfogalmazást a 6. szakaszban.
5. **Hibrid robusztusság.** `K_master` titkos marad, ha **akár** az X25519, **akár** az ML-KEM-768 feltörik — ez számítási tulajdonság, lásd 7.

---

## 2. Jelölés és méretek

| Elem | Méret (bájt) |
|---|---|
| `SUITE` (on-wire kód) | 8 |
| X25519 nyilvános kulcs / megosztott titok | 32 / 32 |
| ML-KEM-768 encaps. kulcs `ek` | 1184 |
| ML-KEM-768 rejtjel `ct` | 1088 |
| ML-KEM-768 megosztott titok `ss` | 32 |
| Nonce `N_G`, `N_E` | 16 |
| Kulcsmegerősítő MAC | 16 |

**`SUITE` (8 bájt, rögzített on-wire kód):** `0x01 ‖ "HPQC768"` (verzióbájt + 7 ASCII bájt).
Az ember által olvasható címke — „HPQC-KE/768 | X25519+ML-KEM-768 | KMAC256” — csak leírás, **nem** a dróton utazó érték.

- GW efemer X25519: `(x, X = x·G)`; GW efemer ML-KEM: `(dk_G, ek_G)` — a GW dekapszulál.
- ECU efemer X25519: `(y, Y = y·G)`.

---

## 3. A kézfogás (3 üzenet)

```
GW                                                        ECU
 |  M1 = SUITE ‖ N_G ‖ X ‖ ek_G                            |
 | ------------------------------------------------------> |   (1240 B)
 |                                                         |   y,Y ; N_E
 |                                                         |   (ct, ss_pq) ← Encaps(ek_G)
 |                                                         |   ss_cl ← X25519(y, X)
 |  M2 = N_E ‖ Y ‖ ct ‖ MAC_E                              |
 | <------------------------------------------------------ |   (1152 B)
 |  ss_pq ← Decaps(dk_G, ct)                               |
 |  ss_cl ← X25519(x, Y)                                   |
 |  verify MAC_E                                           |
 |  M3 = MAC_G                                             |
 | ------------------------------------------------------> |   (16 B)
 |                                                         |   verify MAC_G
```

### Transcript és kulcsszármaztatás (mindkét fél azonosan)

```
τ        = SHA3-256( SUITE ‖ N_G ‖ X ‖ ek_G ‖ N_E ‖ Y ‖ ct )
K_master = KMAC256( key = K_ID, X = ss_cl ‖ ss_pq ‖ τ, L = 256, S = "HPQC-KE/768 master" )
K_conf   = KMAC256( K_master, "",        L = 256, S = "confirm"   )
K_SecOC  = KMAC256( K_master, "",        L = 128, S = "SecOC-MAC" )   // AES-128 CMAC kulcs
FV_epoch = KMAC256( K_master, N_G ‖ N_E, L = 64,  S = "FV-epoch"  )   // SecOC Freshness horgony
MAC_E    = KMAC256( K_conf, "ECU" ‖ τ, L = 128, S = "kc" )
MAC_G    = KMAC256( K_conf, "GW"  ‖ τ, L = 128, S = "kc" )
```

A `K_ID` a KMAC kulcsaként lép be → implicit hitelesítés; a két MAC adja a kulcsmegerősítést.
`K_SecOC` és `FV_epoch` a `K_master` egyirányú KDF-gyermekei: **titkosságuk visszavezethető** a
`K_master` titkosságára (a KMAC egyirányúsága miatt), ezért a formális modell a `K_master`-re
koncentrál.

*Modellezési megjegyzés: a formális modellekben a `kdf(key, X, S)` absztrakció a KMAC
`(kulcs, X üzenet, S testreszabó sztring)` hármasát kódolja. A `K_conf`/`K_SecOC` esetén az üres
`X = ""`-t és a címkét a `kdf` 2./3. argumentuma hordozza (pl. `kdf(K_master, 'confirm', 'confirm')`).
Ez tiszta modellezési kódolás, a bizonyítást nem befolyásolja.*

---

## 4. ISO-TP leképezés CAN FD-re

FirstFrame (FF) PCI = 2 bájt → 62 adatbájt; ConsecutiveFrame (CF) PCI = 1 bájt → 63 adatbájt.

| Üzenet | Méret | Keretek (FF + CF) |
|---|---|---|
| M1 | 1240 B | 1 + 19 = **20** |
| M2 | 1152 B | 1 + 18 = **19** |
| M3 | 16 B | **1** (SingleFrame) |

Plusz FlowControl keretek. Transzport 2 Mbit/s adatfázison ~5–10 ms; a kritikus utat a kripto
dominálja (ML-KEM-768 keygen+encaps+decaps és X25519, nagyságrendileg tíz–néhány tíz ms a
célhardveren — **mérd**). Ezért a kézfogás a **50–500 ms meleg ablakba** való, nem a <50 ms
hidegindításba; azt a meleg gyorsítótár `K_boot` fedi. **A kézfogás soha ne blokkolja a
biztonságkritikus CAN-forgalmat.**

---

## 5. Üzenetformátumok (bájtszinten)

```
M1 = SUITE(8) ‖ N_G(16) ‖ X(32) ‖ ek_G(1184)          = 1240 B
M2 = N_E(16)  ‖ Y(32)   ‖ ct(1088) ‖ MAC_E(16)         = 1152 B
M3 = MAC_G(16)                                          =   16 B
```

Minden mező rögzített hosszal, big-endian. `SUITE[0]` = verzió (0x01).

---

## 6. Előretartó titkosság — pontosan

`K_master = KMAC256(key = K_ID, ss_cl ‖ ss_pq ‖ τ)`. Egy **passzívan rögzítő** támadó a nyilvános
mezőket látja (`X, ek_G, Y, ct, N_G, N_E, SUITE`), így `τ`-t ki tudja számolni. A `K_master`-hez
azonban **mindkét** efemer titok kell: `ss_cl` (= g^{xy}, az `x`/`y` törölve) **és** `ss_pq` (az
`ek_G` alá rejtjelezve, `dk_G` törölve).

Ebből következik a helyes megfogalmazás:

- A `K_ID` **önmagában** való kiszivárgása **nem** fedi fel a korábbi `K_master`-eket, mert a támadónak továbbra sincs meg `ss_cl` és `ss_pq`. A PFS tehát **áll** a hosszú távú kulcs kompromittálásával szemben.
- A rögzített forgalom csak akkor fejthető vissza, ha az efemereket **nem** törlik, **vagy** ha az X25519 **és** az ML-KEM **együtt** törik fel.
- KCI-megjegyzés: a `K_ID` kompromittálása **aktív** megszemélyesítést tesz lehetővé (a `K_ID` szimmetrikus) — ez a PSK-alapú hitelesítés velejárója, és elfogadható a járművön belüli HSM-határon belül. Ezt a modell a `Reveal_KID` szabállyal külön kezeli.

---

## 7. Mit bizonyít a formális modell — és mit NEM

A szimbolikus eszközök (Tamarin/ProVerif) **tökéletesnek** modellezik a kriptót. A mellékelt
Tamarin-modell (feltéve, hogy mindkét primitív ideális) ezeket bizonyítja:

- `K_master` titkossága (ha a `K_ID` nincs felfedve),
- **PFS**: a kész munkamenet kulcsa titkos marad, ha a `K_ID` **később** kerül ki,
- **kétirányú injektív egyezés** (MITM- és visszajátszás-ellenállás), a `SUITE`-ra is kiterjedően.

Amit a modell **nem** fed le, és amit az ePrint/arXiv-változatban egy-egy mondattal jelezni kell:

1. **Hibrid robusztusság (a fő állítás).** „Biztonságos, ha az egyik primitív feltörik" — ez **számítási** állítás a KEM-kombinátorról, nem szimbolikus. Érv: `K_master = KMAC256(K_ID, ss_cl ‖ ss_pq ‖ τ)` biztonságos, ha **bármelyik** bemeneti titok biztonságos, a KMAC mint dual-PRF alapján. Hivatkozás: Giacon–Heuer–Poettering, *KEM Combiners* (2018); Kyber+X25519 TLS-hibrid és X-Wing elemzések. Komoly cikkhez: **CryptoVerif** vagy **EasyCrypt** számítási modell.
2. **ML-KEM szimbolikus közelítése.** Az `aenc`/`adec` idealizált PKE; a FIPS 203 **IND-CCA2** és az **implicit rejection** (érvénytelen `ct`-re álvéletlen `ss`, nem hiba) nincs reprezentálva.
3. **Downgrade.** A modell `SUITE`-integritást bizonyít (a mező nem csavarható el); a több suite közötti valódi downgrade-ellenálláshoz több suite modellezése kell (jövőbeli munka).

A MAC absztrakt `mac/2` függvényként van modellezve, ahol hamisításhoz kell a kulcs — ez a
**sztenderd és helyes** szimbolikus PRF-MAC modellezés, nem hiányosság.

**A commit féloldalas (half-duplex).** A GW a megerősített M2 után „commitol" (ekkor adja ki M3-at),
a végleges lezárás az ECU oldalán az M3 ellenőrzése után történik. A cikkben ezt egy mondatban
rögzítsd, nehogy a bíráló teljes kétoldalas lezárásnak olvassa a GW-commitot.

**További jövőbeli munka a formális modellekben:** az `FV_epoch` (SecOC Freshness horgony) egyik
szimbolikus modellben sincs leképezve (a `K_master`-ből KDF-fel származik, titkossága abból öröklődik);
a ProVerif-modell a `K_SecOC` titkosságát a `kdf`-absztrakcióval ellenőrzi, `kid`-kompromittálás
nélkül (tehát PFS-t ott nem mér — azt a Tamarin fedi); és egy gazdagabb, több-résztvevős,
identitás-alapú egyezési modell (kulcstábla, tisztességtelen partnerekkel) szintén későbbi lépés.

---

## 8. A Tamarin-modell futtatása

```bash
brew install tamarin-prover                 # macOS (Apple Silicon)

tamarin-prover --prove --auto-sources hpqc_ke_768.spthy

# ha a visszafelé keresés elakad (a DH/sources miatt előfordulhat), oracle-lel:
tamarin-prover --prove --heuristic=O --oraclename=hpqc.oracle hpqc_ke_768.spthy
# interaktív vizsgálat:
tamarin-prover interactive hpqc_ke_768.spthy
```

A modell a KEM-et „friss titok PKE-rejtjelezése" trükkel (`aenc`/`adec`), az X25519-et a beépített
`diffie-hellman` elmélettel modellezi; `kdf`/`mac` absztrakt függvények. A `--auto-sources`
rendszerint elintézi a partial-deconstruction problémát; ha nem, szólj a kimenettel, és írok egy
`oracle` szkriptet vagy egy `sources` lemmát a terminációhoz.

**Fontos:** a modellt ebben a környezetben nem tudtam lefuttatni (a Tamarin Haskell-telepítése
hálózati korlátba ütközik). Futtasd le nálad; ePrint/arXiv-on a „nem futtatott" modell gyanús,
ezért a lezárt lemmák (vagy a `tamarin-prover` kimenete) kelljenek a mellékletbe.

---

## 9. Következő lépések

- [ ] Tamarin-futtatás; a négy `all-traces` lemma + az `executable` lezárása.
- [ ] ProVerif-keresztellenőrzés a titkosságra (gyors, push-button).
- [ ] A kombinátor számítási érve (dual-PRF), vagy CryptoVerif-modell — ez adja a cikk súlyát.
- [ ] Referenciaimplementáció + mért idők (STM32H7/G4 natív FDCAN, vagy MCP2518FD).
- [ ] LaTeX-változat arXiv/ePrint beadáshoz.
```
