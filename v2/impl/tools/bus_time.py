#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CALCULATED (not measured) CAN FD wire time. 11-bit IDs, BRS on, STmin=0, BlockSize=0."""
def frame(dl, stuff, arb, dat):
    a = 1 + 11 + 1 + 1 + 1 + 1 + 1          # SOF..BRS
    z = 1 + 1 + 1 + 7 + 3                   # CRC del, ACK, ACK del, EOF, IFS
    d = 1 + 4 + 8 * dl                      # ESI, DLC, data
    crc = 4 + (21 if dl > 16 else 17); fixed = 6 if dl > 16 else 5
    return (a + a * stuff + z) / arb + (d * (1 + stuff) + crc + fixed) / dat
def msg(n, **k):
    f = lambda x: next(v for v in (8, 12, 16, 20, 24, 32, 48, 64) if v >= x)
    if n <= 62: return 1, frame(f(n + 2), **k)
    full, rest = divmod(n - 62, 63)
    t = frame(64, **k) * (1 + full) + (frame(f(rest + 1), **k) if rest else 0) + frame(8, **k)   # + 1 FlowControl
    return 1 + full + (rest > 0), t
for dat in (2e6, 5e6):
    for stuff, name in ((0, "no stuffing"), (0.25, "worst-case stuffing")):
        r = [msg(n, stuff=stuff, arb=5e5, dat=dat) for n in (1256, 1160, 24)]
        print(f"{dat/1e6:.0f} Mbit/s {name:20s} frames {[x[0] for x in r]}  ms {[round(x[1]*1e3,2) for x in r]}  total {sum(x[1] for x in r)*1e3:.1f} ms")
