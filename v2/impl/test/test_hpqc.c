/* SPDX-License-Identifier: Apache-2.0 -- functional, interoperability and negative tests */
#include <stdio.h>
#include <string.h>
#include "hpqc_ke.h"
#include "vectors.h"
static unsigned n_ok, n_bad;
#define CHECK(c) do { if (c) n_ok++; else { n_bad++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

typedef struct { const uint8_t *r; size_t pos; const uint8_t *kid; uint32_t kvn; int fail; } plat;
static int p_rng(void *c, uint8_t *o, size_t n) { plat *p = c; if (p->fail) return -1; memcpy(o, p->r + p->pos, n); p->pos += n; return 0; }
static int p_kmac(void *c, uint32_t v, const char *l, const uint8_t *d, size_t n, uint8_t *o, size_t on) {
  plat *p = c; if (v != p->kvn) return -1; hpqc_kmac256(p->kid, 32, d, n, l, o, on); return 0; }
static void sha3(const uint8_t *d, size_t n, uint8_t o[32]) { hpqc_sponge c; hpqc_sponge_init(&c, 136, 6); hpqc_absorb(&c, d, n); hpqc_squeeze(&c, o, 32); }

static uint8_t m1[HPQC_M1_LEN], m2[HPQC_M2_LEN], m3[HPQC_M3_LEN], h[32], bad[HPQC_M1_LEN];
static hpqc_gw g, g0; static hpqc_ecu e, e0; static hpqc_keys kg, ke; static plat pg, pe; static hpqc_hal hg, he;
static void setup(const tv_t *t, uint16_t sg, uint16_t se) {
  pg = (plat){t->rg, 0, t->kid, t->kvn, 0}; pe = (plat){t->re, 0, t->kid, t->kvn, 0};
  hg = (hpqc_hal){p_rng, p_kmac, &pg}; he = (hpqc_hal){p_rng, p_kmac, &pe};
  hpqc_gw_init(&g, &hg, t->idg, t->ide, sg); hpqc_ecu_init(&e, &he, t->idg, t->ide, se);
}
int main(void) {
  /* 1. X-Wing draft vectors */
  for (unsigned i = 0; i < sizeof XW / sizeof *XW; i++) {
    static uint8_t pk[1216], ct[1120]; uint8_t s1[32], s2[32];
    CHECK(!xwing_keypair(pk, XW[i].seed)); sha3(pk, 1216, h); CHECK(!memcmp(h, XW[i].pkh, 32));
    CHECK(!xwing_encaps(ct, s1, pk, XW[i].eseed)); sha3(ct, 1120, h); CHECK(!memcmp(h, XW[i].cth, 32));
    CHECK(!memcmp(s1, XW[i].ss, 32)); CHECK(!xwing_decaps(s2, ct, XW[i].seed)); CHECK(!memcmp(s1, s2, 32));
  }
  /* 2. full handshakes, byte-exact against the independent Python model, via ISO-TP */
  for (unsigned i = 0; i < 5; i++) {
    const tv_t *t = &TV[i]; static uint8_t rb[1300]; uint8_t f[64]; hpqc_isotp_rx rx = {rb, sizeof rb, 0, 0, 0}; int st = 0;
    setup(t, 1, 1);
    CHECK(hpqc_gw_start(&g, t->kvn, m1) == HPQC_OK); sha3(m1, sizeof m1, h); CHECK(!memcmp(h, t->h1, 32));
    CHECK(hpqc_isotp_frames(sizeof m1) == 20 && hpqc_isotp_frames(sizeof m2) == 19 && hpqc_isotp_frames(sizeof m3) == 1);
    for (unsigned k = 0; k < 20; k++) { size_t n = hpqc_isotp_build(m1, sizeof m1, k, f); st = hpqc_isotp_feed(&rx, f, n); }
    CHECK(st == 1 && rx.len == sizeof m1 && !memcmp(rb, m1, sizeof m1));
    CHECK(hpqc_ecu_on_m1(&e, rb, rx.len, m2) == HPQC_OK); sha3(m2, sizeof m2, h); CHECK(!memcmp(h, t->m2h, 32));
    CHECK(hpqc_gw_on_m2(&g, m2, sizeof m2, m3, &kg) == HPQC_OK); CHECK(!memcmp(m3, t->m3, 24));
    CHECK(hpqc_ecu_on_m3(&e, m3, sizeof m3, &ke) == HPQC_OK);
    CHECK(!memcmp(kg.k_secoc, t->secoc, 16) && !memcmp(ke.k_secoc, t->secoc, 16));
    CHECK(!memcmp(kg.fv_epoch, t->fv, 8) && !memcmp(ke.fv_epoch, t->fv, 8) && kg.suite == 1 && ke.kvn == t->kvn);
    /* replays after completion */
    CHECK(hpqc_gw_on_m2(&g, m2, sizeof m2, m3, &kg) == HPQC_E_STATE); CHECK(hpqc_ecu_on_m3(&e, m3, sizeof m3, &ke) == HPQC_E_STATE);
  }
  /* 3. flip one bit in EVERY byte of every message: must never be accepted */
  const tv_t *t = &TV[0]; setup(t, 1, 1); hpqc_gw_start(&g, t->kvn, m1); e0 = e;
  for (size_t i = 0; i < sizeof m1; i++) { e = e0; memcpy(bad, m1, sizeof m1); bad[i] ^= 1; CHECK(hpqc_ecu_on_m1(&e, bad, sizeof m1, m2) != HPQC_OK); CHECK(e.state == 0); }
  e = e0; pe.pos = 0; CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_OK); g0 = g; e0 = e;
  for (size_t i = 0; i < sizeof m2; i++) { g = g0; memcpy(bad, m2, sizeof m2); bad[i] ^= 0x10; CHECK(hpqc_gw_on_m2(&g, bad, sizeof m2, m3, &kg) != HPQC_OK); }
  g = g0; CHECK(hpqc_gw_on_m2(&g, m2, sizeof m2, m3, &kg) == HPQC_OK);
  for (size_t i = 0; i < sizeof m3; i++) { e = e0; memcpy(bad, m3, sizeof m3); bad[i] ^= 0x80; CHECK(hpqc_ecu_on_m3(&e, bad, sizeof m3, &ke) != HPQC_OK); }
  /* 4. lost M2: identical M1 gives the identical cached M2, no new randomness */
  e = e0; { static uint8_t m2b[HPQC_M2_LEN]; size_t pos = pe.pos; CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2b) == HPQC_OK && !memcmp(m2, m2b, sizeof m2) && pe.pos == pos); }
  CHECK(hpqc_ecu_on_m3(&e, m3, sizeof m3, &ke) == HPQC_OK);
  /* 5. errors: bad M2 erases the ephemeral key; unknown kvn; wrong K_ID; RNG; lengths; non-canonical ek */
  g = g0; memcpy(bad, m2, sizeof m2); bad[1159] ^= 1; CHECK(hpqc_gw_on_m2(&g, bad, sizeof m2, m3, &kg) == HPQC_E_AUTH);
  { uint8_t z[32] = {0}; CHECK(!memcmp(g.xw_seed, z, 32)); } CHECK(hpqc_gw_on_m2(&g, m2, sizeof m2, m3, &kg) == HPQC_E_STATE);
  setup(t, 1, 1); hpqc_gw_start(&g, t->kvn, m1); pe.kvn++; CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_E_KVN);
  setup(t, 1, 1); hpqc_gw_start(&g, t->kvn, m1); pe.kid = TV[1].kid; CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_E_AUTH);
  setup(t, 1, 1); pg.fail = 1; CHECK(hpqc_gw_start(&g, t->kvn, m1) == HPQC_E_RNG);
  setup(t, 1, 1); hpqc_gw_start(&g, t->kvn, m1); pe.fail = 1; CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_E_RNG);
  CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1 - 1, m2) == HPQC_E_FORMAT);
  { uint8_t pk[1216], ct[1120], ss[32]; xwing_keypair(pk, XW[0].seed); pk[0] = 0xFF; pk[1] |= 0x0F; CHECK(xwing_encaps(ct, ss, pk, XW[0].eseed) != 0); }
#ifdef HPQC_TEST_SUITES
  /* 6. downgrade */
  setup(t, 0x8001, 0x8000); hpqc_gw_start(&g, t->kvn, m1); CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_OK && m2[2] == 0x80);
  CHECK(hpqc_gw_on_m2(&g, m2, sizeof m2, m3, &kg) == HPQC_OK && kg.suite == 0x8000);              /* allowed by both policies */
  setup(t, 0x8001, 0x8001); hpqc_gw_start(&g, t->kvn, m1); g0 = g; e0 = e;
  CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_OK && m2[2] == 0 && m2[3] == 1);             /* best common suite wins   */
  memcpy(bad, m2, sizeof m2); bad[2] = 0x80; bad[3] = 0; CHECK(hpqc_gw_on_m2(&g, bad, sizeof m2, m3, &kg) == HPQC_E_AUTH);
  e = e0; memcpy(bad, m1, sizeof m1); bad[3] = 0; CHECK(hpqc_ecu_on_m1(&e, bad, sizeof m1, m2) == HPQC_E_AUTH); /* offer stripped */
  setup(t, 0x0001, 0x8000); hpqc_gw_start(&g, t->kvn, m1); CHECK(hpqc_ecu_on_m1(&e, m1, sizeof m1, m2) == HPQC_E_SUITE);
#endif
  /* 7. identity-key update */
  { uint8_t b[HPQC_KU_LEN], k[32]; uint32_t v = 0; const uint8_t *D = (const uint8_t *)"ECU-0001", *P = (const uint8_t *)"GW-ZONE1";
    hpqc_ku_wrap(KU_KD, D, P, 9, KU_N, KU_KID, b); CHECK(!memcmp(b, KU_BLOB, sizeof b));
    CHECK(hpqc_ku_unwrap(KU_KD, D, P, 8, b, sizeof b, &v, k) == HPQC_OK && v == 9 && !memcmp(k, KU_KID, 32));
    CHECK(hpqc_ku_unwrap(KU_KD, D, P, 9, b, sizeof b, &v, k) == HPQC_E_ROLLBACK);
    CHECK(hpqc_ku_unwrap(KU_KD, P, D, 8, b, sizeof b, &v, k) == HPQC_E_FORMAT);
    for (size_t i = 0; i < sizeof b; i++) { b[i] ^= 4; CHECK(hpqc_ku_unwrap(KU_KD, D, P, 8, b, sizeof b, &v, k) != HPQC_OK); b[i] ^= 4; } }
  /* 8. ISO-TP: wrong sequence number and oversize */
  { uint8_t f[64]; static uint8_t rb[1300]; hpqc_isotp_rx rx = {rb, sizeof rb, 0, 0, 0}; size_t n;
    hpqc_isotp_build(m1, sizeof m1, 0, f); CHECK(hpqc_isotp_feed(&rx, f, 64) == 2); n = hpqc_isotp_build(m1, sizeof m1, 2, f); CHECK(hpqc_isotp_feed(&rx, f, n) == -1);
    CHECK(hpqc_isotp_feed(&rx, f, n) == -1); rx.cap = 1000; hpqc_isotp_build(m1, sizeof m1, 0, f); CHECK(hpqc_isotp_feed(&rx, f, 64) == -1); }
  printf("%u checks passed, %u failed\n", n_ok, n_bad);
  return n_bad != 0;
}
