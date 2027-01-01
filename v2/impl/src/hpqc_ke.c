/* SPDX-License-Identifier: Apache-2.0 -- HPQC-KE/768 v2 handshake and key update */
#include <string.h>
#include "hpqc_ke.h"
#define L(x) "HPQC-KE/768 v2 " x
enum { ST_IDLE = 0, ST_WAIT = 1 };

static void put_hdr(uint8_t *p, uint8_t type, uint16_t suite, uint32_t kvn) {
  p[0] = HPQC_VERSION; p[1] = type; p[2] = (uint8_t)(suite >> 8); p[3] = (uint8_t)suite;
  for (unsigned i = 0; i < 4; i++) p[4 + i] = (uint8_t)(kvn >> (24u - 8u * i));
}
static uint16_t get_suite(const uint8_t *p) { return (uint16_t)((p[2] << 8) | p[3]); }
static uint32_t get32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
/* highest-priority common suite; the real suite always wins over the test suite */
static uint16_t pick(uint16_t common) {
  if (common & HPQC_SUITE_XWING768) return HPQC_SUITE_XWING768;
#ifdef HPQC_TEST_SUITES
  if (common & HPQC_SUITE_TESTWEAK) return HPQC_SUITE_TESTWEAK;
#endif
  return 0;
}
/* MAC_1 covers both identities and M1 up to the MAC */
static int mac1(const hpqc_hal *h, const uint8_t idg[8], const uint8_t ide[8], const uint8_t *m1, uint8_t out[HPQC_MAC]) {
  uint8_t d[32]; hpqc_sponge c;
  hpqc_sponge_init(&c, 136, 0x06);
  hpqc_absorb(&c, idg, 8); hpqc_absorb(&c, ide, 8); hpqc_absorb(&c, m1, HPQC_M1_LEN - HPQC_MAC);
  hpqc_squeeze(&c, d, 32);
  return h->kid_kmac(h->ctx, get32(m1 + 4), L("m1"), d, 32, out, HPQC_MAC);
}
/* tau, K_master and children; wipes every intermediate value */
static int schedule(const hpqc_hal *h, const uint8_t idg[8], const uint8_t ide[8], const uint8_t *m1,
                    const uint8_t *m2, const uint8_t ss[32],
                    uint8_t mac_e[HPQC_MAC], uint8_t mac_g[HPQC_MAC], hpqc_keys *k) {
  uint8_t buf[3 + 32], *tau = buf + 3, km[32], kk[32], kc[32]; hpqc_sponge c; int rc;
  hpqc_sponge_init(&c, 136, 0x06);
  hpqc_absorb(&c, L("transcript"), sizeof L("transcript") - 1u);
  hpqc_absorb(&c, idg, 8); hpqc_absorb(&c, ide, 8);
  hpqc_absorb(&c, m1, HPQC_M1_LEN); hpqc_absorb(&c, m2, HPQC_M2_LEN - HPQC_MAC);
  hpqc_squeeze(&c, tau, 32);
  rc = h->kid_kmac(h->ctx, get32(m1 + 4), L("auth"), tau, 32, km, 32);
  if (rc == 0) {
    memset(k, 0, sizeof *k);               /* no uninitialised padding leaves here */
    hpqc_kmac256(ss, 32, tau, 32, L("kem"), kk, 32);
    for (unsigned i = 0; i < 32; i++) km[i] ^= kk[i];
    hpqc_kmac256(km, 32, NULL, 0, L("confirm"), kc, 32);
    hpqc_kmac256(km, 32, NULL, 0, L("SecOC-MAC"), k->k_secoc, 16);
    hpqc_kmac256(km, 32, NULL, 0, L("FV-epoch"), k->fv_epoch, 8);
    memcpy(buf, "ECU", 3); hpqc_kmac256(kc, 32, buf, 35, L("kc"), mac_e, HPQC_MAC);
    memcpy(buf + 1, "GW", 2); hpqc_kmac256(kc, 32, buf + 1, 34, L("kc"), mac_g, HPQC_MAC);
    k->suite = get_suite(m2); k->kvn = get32(m1 + 4);
  }
  hpqc_wipe(km, 32); hpqc_wipe(kk, 32); hpqc_wipe(kc, 32);
  return rc;
}
/* ---- gateway ---- */
void hpqc_gw_init(hpqc_gw *g, const hpqc_hal *h, const uint8_t a[8], const uint8_t b[8], uint16_t s) {
  memset(g, 0, sizeof *g); g->hal = h; memcpy(g->id_gw, a, 8); memcpy(g->id_ecu, b, 8); g->suites = s;
}
void hpqc_gw_abort(hpqc_gw *g) { hpqc_wipe(g->xw_seed, 32); g->state = ST_IDLE; }

hpqc_rc hpqc_gw_start(hpqc_gw *g, uint32_t kvn, uint8_t m1[HPQC_M1_LEN]) {
  uint8_t pk[1216];
  hpqc_gw_abort(g);
  put_hdr(g->m1, HPQC_T_M1, g->suites, kvn);
  if (g->hal->rng(g->hal->ctx, g->m1 + 8, 16) || g->hal->rng(g->hal->ctx, g->xw_seed, 32)) { hpqc_gw_abort(g); return HPQC_E_RNG; }
  if (xwing_keypair(pk, g->xw_seed)) { hpqc_gw_abort(g); return HPQC_E_INTERNAL; }
  memcpy(g->m1 + 24, pk + 1184, 32); memcpy(g->m1 + 56, pk, 1184);
  if (mac1(g->hal, g->id_gw, g->id_ecu, g->m1, g->m1 + HPQC_M1_LEN - HPQC_MAC)) { hpqc_gw_abort(g); return HPQC_E_KVN; }
  memcpy(m1, g->m1, HPQC_M1_LEN); g->kvn = kvn; g->state = ST_WAIT;
  return HPQC_OK;
}
hpqc_rc hpqc_gw_on_m2(hpqc_gw *g, const uint8_t *m2, size_t len, uint8_t m3[HPQC_M3_LEN], hpqc_keys *out) {
  uint8_t ct[1120], ss[32], me[HPQC_MAC], mg[HPQC_MAC]; hpqc_keys k; uint16_t s; hpqc_rc rc = HPQC_E_INTERNAL;
  if (g->state != ST_WAIT) return HPQC_E_STATE;
  if (len != HPQC_M2_LEN || m2[0] != HPQC_VERSION || m2[1] != HPQC_T_M2 || get32(m2 + 4) != g->kvn) return HPQC_E_FORMAT;
  s = get_suite(m2);
  if (s == 0 || (s & (s - 1u)) || !(s & g->suites)) return HPQC_E_SUITE;
  memcpy(ct, m2 + 56, 1088); memcpy(ct + 1088, m2 + 24, 32);
#ifdef HPQC_TEST_SUITES
  if (s == HPQC_SUITE_TESTWEAK) memcpy(ss, m2 + 56, 32); else
#endif
  if (xwing_decaps(ss, ct, g->xw_seed)) goto done;
  if (schedule(g->hal, g->id_gw, g->id_ecu, g->m1, m2, ss, me, mg, &k)) { rc = HPQC_E_KVN; goto done; }
  if (hpqc_ct_differs(me, m2 + HPQC_M2_LEN - HPQC_MAC, HPQC_MAC)) { rc = HPQC_E_AUTH; goto done; }
  put_hdr(m3, HPQC_T_M3, s, g->kvn); memcpy(m3 + 8, mg, HPQC_MAC); *out = k; rc = HPQC_OK;
done:
  hpqc_gw_abort(g);                      /* ephemeral key is single use, success or not */
  hpqc_wipe(ss, 32); hpqc_wipe(&k, sizeof k); hpqc_wipe(mg, sizeof mg); hpqc_wipe(me, sizeof me);
  return rc;
}
/* ---- ECU ---- */
void hpqc_ecu_init(hpqc_ecu *e, const hpqc_hal *h, const uint8_t a[8], const uint8_t b[8], uint16_t s) {
  memset(e, 0, sizeof *e); e->hal = h; memcpy(e->id_gw, a, 8); memcpy(e->id_ecu, b, 8); e->suites = s;
}
void hpqc_ecu_abort(hpqc_ecu *e) {
  hpqc_wipe(&e->pending, sizeof e->pending); hpqc_wipe(e->mac_g, HPQC_MAC); e->state = ST_IDLE;
}
hpqc_rc hpqc_ecu_on_m1(hpqc_ecu *e, const uint8_t *m1, size_t len, uint8_t m2[HPQC_M2_LEN]) {
  uint8_t h[32], mac[HPQC_MAC], pk[1216], ct[1120], ss[32], es[64], me[HPQC_MAC]; hpqc_sponge c; uint16_t s; hpqc_rc rc = HPQC_OK;
  if (len != HPQC_M1_LEN || m1[0] != HPQC_VERSION || m1[1] != HPQC_T_M1) return HPQC_E_FORMAT;
  hpqc_sponge_init(&c, 136, 0x06); hpqc_absorb(&c, m1, len); hpqc_squeeze(&c, h, 32);
  if (e->state == ST_WAIT && !hpqc_ct_differs(h, e->m1_hash, 32)) { memcpy(m2, e->m2, HPQC_M2_LEN); return HPQC_OK; }
  /* cheap symmetric check first: forged M1 never reaches the asymmetric code */
  if (mac1(e->hal, e->id_gw, e->id_ecu, m1, mac)) return HPQC_E_KVN;
  if (hpqc_ct_differs(mac, m1 + HPQC_M1_LEN - HPQC_MAC, HPQC_MAC)) return HPQC_E_AUTH;
  s = pick((uint16_t)(get_suite(m1) & e->suites));
  if (!s) return HPQC_E_SUITE;
  hpqc_ecu_abort(e);
  put_hdr(e->m2, HPQC_T_M2, s, get32(m1 + 4));
  if (e->hal->rng(e->hal->ctx, e->m2 + 8, 16) || e->hal->rng(e->hal->ctx, es, 64)) return HPQC_E_RNG;
  memcpy(pk, m1 + 56, 1184); memcpy(pk + 1184, m1 + 24, 32);
  if (xwing_encaps(ct, ss, pk, es)) rc = HPQC_E_KEY;
  if (rc == HPQC_OK) {
#ifdef HPQC_TEST_SUITES
    if (s == HPQC_SUITE_TESTWEAK) memcpy(ss, ct, 32);
#endif
    memcpy(e->m2 + 24, ct + 1088, 32); memcpy(e->m2 + 56, ct, 1088);
    if (schedule(e->hal, e->id_gw, e->id_ecu, m1, e->m2, ss, me, e->mac_g, &e->pending)) rc = HPQC_E_KVN;
  }
  hpqc_wipe(es, 64); hpqc_wipe(ss, 32);
  if (rc != HPQC_OK) { hpqc_ecu_abort(e); return rc; }
  memcpy(e->m2 + HPQC_M2_LEN - HPQC_MAC, me, HPQC_MAC);
  memcpy(e->m1_hash, h, 32); memcpy(m2, e->m2, HPQC_M2_LEN); e->state = ST_WAIT;
  return HPQC_OK;
}
hpqc_rc hpqc_ecu_on_m3(hpqc_ecu *e, const uint8_t *m3, size_t len, hpqc_keys *out) {
  if (e->state != ST_WAIT) return HPQC_E_STATE;
  if (len != HPQC_M3_LEN || m3[0] != HPQC_VERSION || m3[1] != HPQC_T_M3) return HPQC_E_FORMAT;
  if (get_suite(m3) != e->pending.suite || get32(m3 + 4) != e->pending.kvn) return HPQC_E_FORMAT;
  if (hpqc_ct_differs(m3 + 8, e->mac_g, HPQC_MAC)) { hpqc_ecu_abort(e); return HPQC_E_AUTH; }
  *out = e->pending; hpqc_ecu_abort(e);
  return HPQC_OK;
}
/* ---- key update: hdr 38 (ver,type,dev,peer,kvn,nonce) | C 32 | T 32 ---- */
static void ku_keys(const uint8_t kd[32], const uint8_t *blob, uint8_t kw[32], uint8_t pad[32], uint8_t tag[32]) {
  hpqc_kmac256(kd, 32, blob, 38, L("kid-kek"), kw, 32);
  hpqc_kmac256(kw, 32, NULL, 0, L("kid-enc"), pad, 32);
  hpqc_kmac256(kw, 32, blob + 38, 32, L("kid-tag"), tag, 32);
}
hpqc_rc hpqc_ku_wrap(const uint8_t kd[32], const uint8_t dev[8], const uint8_t peer[8], uint32_t kvn,
                     const uint8_t nonce[16], const uint8_t kid[32], uint8_t b[HPQC_KU_LEN]) {
  uint8_t kw[32], pad[32], tag[32];
  b[0] = HPQC_VERSION; b[1] = HPQC_T_KEYUPDATE; memcpy(b + 2, dev, 8); memcpy(b + 10, peer, 8);
  for (unsigned i = 0; i < 4; i++) b[18 + i] = (uint8_t)(kvn >> (24u - 8u * i));
  memcpy(b + 22, nonce, 16); memset(b + 38, 0, 32);
  ku_keys(kd, b, kw, pad, tag);
  for (unsigned i = 0; i < 32; i++) b[38 + i] = (uint8_t)(kid[i] ^ pad[i]);
  ku_keys(kd, b, kw, pad, tag); memcpy(b + 70, tag, 32);
  hpqc_wipe(kw, 32); hpqc_wipe(pad, 32); return HPQC_OK;
}
hpqc_rc hpqc_ku_unwrap(const uint8_t kd[32], const uint8_t dev[8], const uint8_t peer[8], uint32_t cur,
                       const uint8_t *b, size_t len, uint32_t *kvn, uint8_t kid[32]) {
  uint8_t kw[32], pad[32], tag[32]; hpqc_rc rc = HPQC_OK;
  if (len != HPQC_KU_LEN || b[0] != HPQC_VERSION || b[1] != HPQC_T_KEYUPDATE) return HPQC_E_FORMAT;
  if (memcmp(b + 2, dev, 8) || memcmp(b + 10, peer, 8)) return HPQC_E_FORMAT;
  ku_keys(kd, b, kw, pad, tag);
  if (hpqc_ct_differs(tag, b + 70, 32)) rc = HPQC_E_AUTH;
  else if (get32(b + 18) <= cur) rc = HPQC_E_ROLLBACK;
  else { *kvn = get32(b + 18); for (unsigned i = 0; i < 32; i++) kid[i] = (uint8_t)(b[38 + i] ^ pad[i]); }
  hpqc_wipe(kw, 32); hpqc_wipe(pad, 32); return rc;
}
