# Performance: status

**There are no hardware measurements yet.** Nothing below is an ECU timing.

| Step (portable C, -O3, no assembly) | Instructions, emulated Cortex-M4 | Stack |
|---|---|---|
| GW: build M1 | 2.02 M | 18.1 KB |
| ECU: M1 -> M2 | 4.87 M | 20.2 KB |
| GW: M2 -> M3 | 5.21 M | 23.6 KB |

A Cortex-M4 needs at least about one cycle per instruction, so at 170 MHz the three steps take **at least** about
12 + 29 + 31 = 71 ms with this portable code. Flash wait states add to this; optimised assembly lowers it.

Code size (Cortex-M4, -O2, before unused functions are removed): about 61 KB, of which Monocypher is 43 KB.

Bus time, calculated with `impl/tools/bus_time.py` (500 kbit/s arbitration, one FlowControl per long message, no gaps):
13.3-16.2 ms at 2 Mbit/s and 6.8-8.2 ms at 5 Mbit/s. Without stuffing the v1 figure of 12-14 ms is in the same range.

## To measure
1. `impl/bench/bench_stm32.c` on a NUCLEO-G474RE. Instructions are at the top of the file. It prints CSV with cycles, time and stack.
2. Record board, clock, flash wait states, cache setting, compiler and flags.
3. Repeat with mlkem-native or pqm4 assembly, then with CAN FD between two boards.
4. AURIX and S32K need the vendor tool chain. HSM figures need vendor documents, usually under NDA.
