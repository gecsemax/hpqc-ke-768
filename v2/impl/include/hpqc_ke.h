/* SPDX-License-Identifier: Apache-2.0
 * HPQC-KE/768 v2 -- X-Wing based hybrid key exchange for AUTOSAR SecOC over CAN FD.
 * Research reference code. NOT reviewed, NOT certified, NOT for production vehicles. */
#ifndef HPQC_KE_H
#define HPQC_KE_H
#include <stddef.h>
#include <stdint.h>

#define HPQC_VERSION      0x02u
#define HPQC_T_M1         0x01u
#define HPQC_T_M2         0x02u
#define HPQC_T_M3         0x03u
#define HPQC_T_KEYUPDATE  0x10u
#define HPQC_T_ALERT      0x7Fu

/* suite bits: M1 carries a set (offer), M2/M3 exactly one bit */
#define HPQC_SUITE_XWING768 0x0001u   /* mandatory to implement */
#ifdef HPQC_TEST_SUITES
#define HPQC_SUITE_TESTWEAK 0x8000u   /* test builds only: KEM secret is public */
#endif

#define HPQC_HDR    8u
#define HPQC_MAC    16u
#define HPQC_M1_LEN 1256u   /* hdr 8 | N_G 16 | X 32 | ek 1184 | MAC_1 16 -> 20 frames */
#define HPQC_M2_LEN 1160u   /* hdr 8 | N_E 16 | Y 32 | ct 1088 | MAC_E 16 -> 19 frames */
#define HPQC_M3_LEN 24u     /* hdr 8 | MAC_G 16                           ->  1 frame  */
#define HPQC_KU_LEN 102u    /* key-update blob */

typedef enum {
  HPQC_OK = 0,
  HPQC_E_STATE,    /* message not expected now                    -> ignore          */
  HPQC_E_FORMAT,   /* length, version or type wrong               -> ignore          */
  HPQC_E_KVN,      /* identity-key version unknown                -> alert allowed   */
  HPQC_E_SUITE,    /* no common suite / not offered               -> alert allowed   */
  HPQC_E_AUTH,     /* MAC wrong: state erased                     -> silent, DTC     */
  HPQC_E_KEY,      /* encapsulation key fails FIPS 203 check      -> state erased    */
  HPQC_E_RNG,      /* random source failed                        -> state erased    */
  HPQC_E_ROLLBACK, /* key update not newer than the installed one -> reject, DTC     */
  HPQC_E_INTERNAL
} hpqc_rc;

/* Platform hooks. kid_kmac keeps K_ID inside the HSM: the library never sees it. */
typedef struct {
  int (*rng)(void *ctx, uint8_t *out, size_t len);                        /* 0 = ok */
  /* out = KMAC256(K_ID[kvn], data, outlen*8, label);  0 = ok, else unknown kvn */
  int (*kid_kmac)(void *ctx, uint32_t kvn, const char *label,
                  const uint8_t *data, size_t len, uint8_t *out, size_t outlen);
  void *ctx;
} hpqc_hal;

typedef struct {
  uint8_t  k_secoc[16];
  uint8_t  fv_epoch[8];
  uint16_t suite;
  uint32_t kvn;
} hpqc_keys;

typedef struct {
  const hpqc_hal *hal;
  uint8_t  id_gw[8], id_ecu[8];
  uint16_t suites;          /* local policy: suites this node accepts */
  uint32_t kvn;
  int      state;
  uint8_t  xw_seed[32];     /* X-Wing decapsulation seed (ephemeral)  */
  uint8_t  m1[HPQC_M1_LEN];
} hpqc_gw;

typedef struct {
  const hpqc_hal *hal;
  uint8_t  id_gw[8], id_ecu[8];
  uint16_t suites;
  int      state;
  uint8_t  m1_hash[32];     /* to recognise a retransmitted M1 */
  uint8_t  m2[HPQC_M2_LEN]; /* cached for retransmission       */
  uint8_t  mac_g[HPQC_MAC];
  hpqc_keys pending;
} hpqc_ecu;

void    hpqc_gw_init (hpqc_gw *,  const hpqc_hal *, const uint8_t id_gw[8], const uint8_t id_ecu[8], uint16_t suites);
void    hpqc_ecu_init(hpqc_ecu *, const hpqc_hal *, const uint8_t id_gw[8], const uint8_t id_ecu[8], uint16_t suites);
hpqc_rc hpqc_gw_start (hpqc_gw *,  uint32_t kvn, uint8_t m1[HPQC_M1_LEN]);
hpqc_rc hpqc_ecu_on_m1(hpqc_ecu *, const uint8_t *m1, size_t len, uint8_t m2[HPQC_M2_LEN]);
hpqc_rc hpqc_gw_on_m2 (hpqc_gw *,  const uint8_t *m2, size_t len, uint8_t m3[HPQC_M3_LEN], hpqc_keys *);
hpqc_rc hpqc_ecu_on_m3(hpqc_ecu *, const uint8_t *m3, size_t len, hpqc_keys *);
/* timeout or shutdown: erase all ephemeral secrets */
void    hpqc_gw_abort (hpqc_gw *);
void    hpqc_ecu_abort(hpqc_ecu *);

/* Identity-key provisioning / ECU replacement */
hpqc_rc hpqc_ku_wrap  (const uint8_t k_dev[32], const uint8_t dev[8], const uint8_t peer[8], uint32_t kvn,
                       const uint8_t nonce[16], const uint8_t kid[32], uint8_t blob[HPQC_KU_LEN]);
hpqc_rc hpqc_ku_unwrap(const uint8_t k_dev[32], const uint8_t dev[8], const uint8_t peer[8], uint32_t installed_kvn,
                       const uint8_t *blob, size_t len, uint32_t *kvn, uint8_t kid[32]);

/* X-Wing (draft-connolly-cfrg-xwing-kem), derandomised */
int  xwing_keypair(uint8_t pk[1216], const uint8_t seed[32]);
int  xwing_encaps (uint8_t ct[1120], uint8_t ss[32], const uint8_t pk[1216], const uint8_t eseed[64]);
int  xwing_decaps (uint8_t ss[32], const uint8_t ct[1120], const uint8_t seed[32]);

/* SHA-3 / KMAC */
typedef struct { uint64_t s[25]; unsigned rate, pos; uint8_t ds; } hpqc_sponge;
void hpqc_sponge_init(hpqc_sponge *, unsigned rate, uint8_t ds);
void hpqc_absorb (hpqc_sponge *, const void *, size_t);
void hpqc_squeeze(hpqc_sponge *, uint8_t *, size_t);  /* call once */
void hpqc_kmac256(const uint8_t *k, size_t klen, const uint8_t *x, size_t xlen,
                  const char *label, uint8_t *out, size_t outlen);
int  hpqc_ct_differs(const uint8_t *a, const uint8_t *b, size_t n);
void hpqc_wipe(void *, size_t);

/* ISO 15765-2 on 64-byte CAN FD frames: number of frames / build frame i. */
unsigned hpqc_isotp_frames(size_t len);
size_t   hpqc_isotp_build(const uint8_t *msg, size_t len, unsigned i, uint8_t frame[64]);
typedef struct { uint8_t *buf; size_t cap, len, got; uint8_t sn; } hpqc_isotp_rx;
/* 0 = need more, 1 = complete, 2 = first frame accepted (send FlowControl), <0 = error (reset) */
int      hpqc_isotp_feed(hpqc_isotp_rx *, const uint8_t *frame, size_t flen);
#endif
