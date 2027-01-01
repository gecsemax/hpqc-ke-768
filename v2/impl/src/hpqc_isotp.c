/* SPDX-License-Identifier: Apache-2.0
 * Minimal ISO 15765-2 segmentation for 64-byte CAN FD frames (normal addressing).
 * FF: 2-byte PCI, 62 data bytes; CF: 1-byte PCI, 63 data bytes. Timers and FlowControl
 * transmission belong to the integration layer (normally AUTOSAR CanTp). */
#include <string.h>
#include "hpqc_ke.h"
static const uint8_t DL[] = {8,12,16,20,24,32,48,64};
static size_t dlc(size_t n) { for (unsigned i = 0; i < sizeof DL; i++) if (n <= DL[i]) return DL[i]; return 64; }

unsigned hpqc_isotp_frames(size_t n) { return n <= 62 ? 1u : 1u + (unsigned)((n - 62 + 62) / 63); }
size_t hpqc_isotp_build(const uint8_t *m, size_t n, unsigned i, uint8_t f[64]) {
  memset(f, 0xCC, 64);
  if (n <= 62) { f[0] = 0; f[1] = (uint8_t)n; memcpy(f + 2, m, n); return dlc(n + 2); }
  if (i == 0) { f[0] = (uint8_t)(0x10u | (n >> 8)); f[1] = (uint8_t)n; memcpy(f + 2, m, 62); return 64; }
  size_t o = 62u + (size_t)(i - 1u) * 63u, c = n - o < 63 ? n - o : 63;
  f[0] = (uint8_t)(0x20u | (i & 15u)); memcpy(f + 1, m + o, c); return dlc(c + 1);
}
int hpqc_isotp_feed(hpqc_isotp_rx *r, const uint8_t *f, size_t n) {
  if (n < 2) return -1;
  switch (f[0] >> 4) {
  case 0: { size_t l = f[0] ? (f[0] & 15u) : f[1], h = f[0] ? 1u : 2u;
    if (l == 0 || l + h > n || l > r->cap) return -1;
    memcpy(r->buf, f + h, l); r->len = r->got = l; return 1; }
  case 1: { size_t l = ((size_t)(f[0] & 15u) << 8) | f[1];
    r->got = 0; if (n != 64 || l <= 62 || l > r->cap) return -1;
    memcpy(r->buf, f + 2, 62); r->len = l; r->got = 62; r->sn = 1; return 2; }
  case 2: { size_t c = r->len - r->got;
    if (r->got == 0 || r->got >= r->len) return -1;
    if (c > 63) c = 63;
    if ((f[0] & 15u) != r->sn || n < c + 1) { r->got = r->len = 0; return -1; }
    memcpy(r->buf + r->got, f + 1, c); r->got += c; r->sn = (uint8_t)((r->sn + 1u) & 15u);
    return r->got == r->len; }
  default: return -1;
  }
}
