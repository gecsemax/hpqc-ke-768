/* SPDX-License-Identifier: Apache-2.0
 * X-Wing per draft-connolly-cfrg-xwing-kem, on mlkem-native and Monocypher. */
#include <string.h>
#include "hpqc_ke.h"
#include "mlkem_native.h"
#include "monocypher.h"
#define MLK(f) hpqc_mlk_##f   /* see MLK_CONFIG_NAMESPACE_PREFIX in the Makefile */

static int expand(const uint8_t seed[32], uint8_t *pkm, uint8_t *skm, uint8_t skx[32]) {
  uint8_t e[96]; hpqc_sponge c; int rc;
  hpqc_sponge_init(&c, 136, 0x1F); hpqc_absorb(&c, seed, 32); hpqc_squeeze(&c, e, 96);
  rc = MLK(keypair_derand)(pkm, skm, e);
  memcpy(skx, e + 64, 32); hpqc_wipe(e, sizeof e);
  return rc;
}
static void combine(uint8_t ss[32], const uint8_t ssm[32], const uint8_t ssx[32],
                    const uint8_t ctx[32], const uint8_t pkx[32]) {
  static const uint8_t label[6] = {0x5c,0x2e,0x2f,0x2f,0x5e,0x5c};
  hpqc_sponge c;
  hpqc_sponge_init(&c, 136, 0x06);
  hpqc_absorb(&c, ssm, 32); hpqc_absorb(&c, ssx, 32); hpqc_absorb(&c, ctx, 32);
  hpqc_absorb(&c, pkx, 32); hpqc_absorb(&c, label, 6); hpqc_squeeze(&c, ss, 32);
}
int xwing_keypair(uint8_t pk[1216], const uint8_t seed[32]) {
  uint8_t skm[2400], skx[32]; int rc = expand(seed, pk, skm, skx);
  crypto_x25519_public_key(pk + 1184, skx);
  hpqc_wipe(skm, sizeof skm); hpqc_wipe(skx, 32); return rc;
}
int xwing_encaps(uint8_t ct[1120], uint8_t ss[32], const uint8_t pk[1216], const uint8_t eseed[64]) {
  uint8_t ssm[32], ssx[32]; int rc;
  rc = MLK(check_pk)(pk);                       /* FIPS 203, 7.2 modulus check */
  if (rc == 0) rc = MLK(enc_derand)(ct, ssm, pk, eseed);
  if (rc == 0) {
    crypto_x25519_public_key(ct + 1088, eseed + 32);
    crypto_x25519(ssx, eseed + 32, pk + 1184);
    combine(ss, ssm, ssx, ct + 1088, pk + 1184);
  }
  hpqc_wipe(ssm, 32); hpqc_wipe(ssx, 32); return rc;
}
int xwing_decaps(uint8_t ss[32], const uint8_t ct[1120], const uint8_t seed[32]) {
  uint8_t pkm[1184], skm[2400], skx[32], pkx[32], ssm[32], ssx[32]; int rc;
  rc = expand(seed, pkm, skm, skx);
  if (rc == 0) rc = MLK(dec)(ssm, ct, skm);
  if (rc == 0) {
    crypto_x25519_public_key(pkx, skx); crypto_x25519(ssx, skx, ct + 1088);
    combine(ss, ssm, ssx, ct + 1088, pkx);
  }
  hpqc_wipe(skm, sizeof skm); hpqc_wipe(skx, 32); hpqc_wipe(ssm, 32); hpqc_wipe(ssx, 32);
  return rc;
}
