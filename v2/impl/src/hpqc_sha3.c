/* SPDX-License-Identifier: Apache-2.0 -- FIPS 202 sponge and SP 800-185 KMAC256 */
#include <string.h>
#include "hpqc_ke.h"

static const uint64_t RC[24] = {
  0x0000000000000001u,0x0000000000008082u,0x800000000000808Au,0x8000000080008000u,
  0x000000000000808Bu,0x0000000080000001u,0x8000000080008081u,0x8000000000008009u,
  0x000000000000008Au,0x0000000000000088u,0x0000000080008009u,0x000000008000000Au,
  0x000000008000808Bu,0x800000000000008Bu,0x8000000000008089u,0x8000000000008003u,
  0x8000000000008002u,0x8000000000000080u,0x000000000000800Au,0x800000008000000Au,
  0x8000000080008081u,0x8000000000008080u,0x0000000080000001u,0x8000000080008008u };
static const uint8_t ROT[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
static const uint8_t PIL[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
#define ROL(x,n) (((x) << (n)) | ((x) >> (64u - (n))))

static void keccakf(uint64_t s[25]) {
  uint64_t bc[5], t;
  for (unsigned r = 0; r < 24; r++) {
    for (unsigned i = 0; i < 5; i++) bc[i] = s[i] ^ s[i+5] ^ s[i+10] ^ s[i+15] ^ s[i+20];
    for (unsigned i = 0; i < 5; i++) {
      t = bc[(i+4)%5] ^ ROL(bc[(i+1)%5], 1);
      for (unsigned j = 0; j < 25; j += 5) s[j+i] ^= t;
    }
    t = s[1];
    for (unsigned i = 0; i < 24; i++) { uint64_t u = s[PIL[i]]; s[PIL[i]] = ROL(t, ROT[i]); t = u; }
    for (unsigned j = 0; j < 25; j += 5) {
      for (unsigned i = 0; i < 5; i++) bc[i] = s[j+i];
      for (unsigned i = 0; i < 5; i++) s[j+i] ^= ~bc[(i+1)%5] & bc[(i+2)%5];
    }
    s[0] ^= RC[r];
  }
}
static void xorbyte(hpqc_sponge *c, unsigned i, uint8_t b) { c->s[i >> 3] ^= (uint64_t)b << (8u * (i & 7u)); }

void hpqc_sponge_init(hpqc_sponge *c, unsigned rate, uint8_t ds) { memset(c, 0, sizeof *c); c->rate = rate; c->ds = ds; }
void hpqc_absorb(hpqc_sponge *c, const void *p, size_t n) {
  const uint8_t *d = p;
  while (n--) { xorbyte(c, c->pos++, *d++); if (c->pos == c->rate) { keccakf(c->s); c->pos = 0; } }
}
void hpqc_squeeze(hpqc_sponge *c, uint8_t *out, size_t n) {
  xorbyte(c, c->pos, c->ds); xorbyte(c, c->rate - 1u, 0x80u); keccakf(c->s);
  for (unsigned i = 0; n--; i++) {
    if (i == c->rate) { keccakf(c->s); i = 0; }
    *out++ = (uint8_t)(c->s[i >> 3] >> (8u * (i & 7u)));
  }
  hpqc_wipe(c, sizeof *c);
}
static void absorb_enc(hpqc_sponge *c, size_t v, int right) {   /* left_/right_encode */
  uint8_t b[10]; unsigned n = 1; size_t t = v;
  while (t >>= 8) n++;
  if (!right) b[0] = (uint8_t)n;
  for (unsigned i = 0; i < n; i++) b[(right ? 0u : 1u) + i] = (uint8_t)(v >> (8u * (n - 1u - i)));
  if (right) b[n] = (uint8_t)n;
  hpqc_absorb(c, b, n + 1u);
}
static void pad(hpqc_sponge *c) { const uint8_t z = 0; while (c->pos) hpqc_absorb(c, &z, 1); }

void hpqc_kmac256(const uint8_t *k, size_t klen, const uint8_t *x, size_t xlen,
                  const char *label, uint8_t *out, size_t outlen) {
  hpqc_sponge c; size_t sl = strlen(label);
  hpqc_sponge_init(&c, 136, 0x04);
  absorb_enc(&c, 136, 0);
  absorb_enc(&c, 32, 0); hpqc_absorb(&c, "KMAC", 4);
  absorb_enc(&c, sl * 8u, 0); hpqc_absorb(&c, label, sl); pad(&c);
  absorb_enc(&c, 136, 0); absorb_enc(&c, klen * 8u, 0); hpqc_absorb(&c, k, klen); pad(&c);
  if (xlen) hpqc_absorb(&c, x, xlen);
  absorb_enc(&c, outlen * 8u, 1);
  hpqc_squeeze(&c, out, outlen);
}
int hpqc_ct_differs(const uint8_t *a, const uint8_t *b, size_t n) {
  volatile uint8_t d = 0; while (n--) d = (uint8_t)(d | (*a++ ^ *b++)); return d != 0;
}
void hpqc_wipe(void *p, size_t n) { volatile uint8_t *q = p; while (n--) *q++ = 0; }
