/* SPDX-License-Identifier: Apache-2.0
 * Shared benchmark body. The platform supplies:
 *   uint32_t now(void);           free-running up-counter
 *   void report(const char *op, uint32_t median, uint32_t min, uint32_t max, uint32_t stack);
 *   uint32_t stack_probe(void (*fn)(void));   bytes of stack used, or 0             */
#include <string.h>
#include "hpqc_ke.h"
#ifndef BENCH_N
#define BENCH_N 21
#endif
static uint8_t b_kid[32] = {1, 2, 3}; static uint32_t b_ctr;
/* deterministic generator: BENCHMARK ONLY. Use the hardware TRNG in real firmware. */
static int b_rng(void *c, uint8_t *o, size_t n) { hpqc_sponge s; (void)c; b_ctr++; hpqc_sponge_init(&s, 136, 0x1F); hpqc_absorb(&s, &b_ctr, 4); hpqc_squeeze(&s, o, n); return 0; }
static int b_kmac(void *c, uint32_t v, const char *l, const uint8_t *d, size_t n, uint8_t *o, size_t on) { (void)c; (void)v; hpqc_kmac256(b_kid, 32, d, n, l, o, on); return 0; }
static const hpqc_hal b_hal = {b_rng, b_kmac, 0};
static hpqc_gw B_g; static hpqc_ecu B_e; static hpqc_keys B_kg, B_ke; static int b_err;
static uint8_t B1[HPQC_M1_LEN], B2[HPQC_M2_LEN], B3[HPQC_M3_LEN];
static uint8_t x_pk[1216], x_ct[1120], x_s[32], x_seed[32] = {9}, x_es[64] = {7};
static void op_gw1(void) { b_err |= hpqc_gw_start(&B_g, 1, B1); }
static void op_ecu1(void){ b_err |= hpqc_ecu_on_m1(&B_e, B1, sizeof B1, B2); }
static void op_gw2(void) { b_err |= hpqc_gw_on_m2(&B_g, B2, sizeof B2, B3, &B_kg); }
static void op_ecu2(void){ b_err |= hpqc_ecu_on_m3(&B_e, B3, sizeof B3, &B_ke); }
static void op_kg(void)  { b_err |= xwing_keypair(x_pk, x_seed); }
static void op_enc(void) { b_err |= xwing_encaps(x_ct, x_s, x_pk, x_es); }
static void op_dec(void) { b_err |= xwing_decaps(x_s, x_ct, x_seed); }
static void op_kmac(void){ hpqc_kmac256(b_kid, 32, x_s, 32, "HPQC-KE/768 v2 auth", x_s, 32); }
static int bench_all(void) {
  static const struct { const char *n; void (*f)(void); } op[] = {
    {"GW: build M1", op_gw1}, {"ECU: M1 -> M2", op_ecu1}, {"GW: M2 -> M3", op_gw2}, {"ECU: verify M3", op_ecu2},
    {"X-Wing keygen", op_kg}, {"X-Wing encaps", op_enc}, {"X-Wing decaps", op_dec}, {"KMAC256 (32 B)", op_kmac}};
  enum { K = sizeof op / sizeof *op }; static uint32_t t[K][BENCH_N], st[K];
  const uint8_t a[8] = "GW-ZONE", b[8] = "ECU-001";
  hpqc_gw_init(&B_g, &b_hal, a, b, 1); hpqc_ecu_init(&B_e, &b_hal, a, b, 1);
  for (unsigned i = 0; i < K; i++) st[i] = stack_probe(op[i].f);
  for (unsigned r = 0; r < BENCH_N; r++) for (unsigned i = 0; i < K; i++) { uint32_t s = now(); op[i].f(); t[i][r] = now() - s; }
  for (unsigned i = 0; i < K; i++) {
    for (unsigned x = 1; x < BENCH_N; x++) for (unsigned y = x; y && t[i][y] < t[i][y-1]; y--) { uint32_t q = t[i][y]; t[i][y] = t[i][y-1]; t[i][y-1] = q; }
    report(op[i].n, t[i][BENCH_N / 2], t[i][0], t[i][BENCH_N - 1], st[i]);
  }
  return b_err || memcmp(&B_kg, &B_ke, sizeof B_kg);   /* wrong keys invalidate the run */
}
