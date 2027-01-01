/* SPDX-License-Identifier: Apache-2.0
 * QEMU run with -icount shift=0: one instruction = 1 ns of virtual time, SysTick = 25 MHz,
 * so one tick = 40 instructions. This counts INSTRUCTIONS, NOT CYCLES: no flash wait
 * states, no pipeline, no multi-cycle instructions. It is not a timing measurement. */
#include <stdio.h>
#include "bench_cortexm.h"
#define SYST_CSR (*(volatile uint32_t *)0xE000E010u)
#define SYST_RVR (*(volatile uint32_t *)0xE000E014u)
#define SYST_CVR (*(volatile uint32_t *)0xE000E018u)
static uint32_t now(void) { return (0xFFFFFFu - SYST_CVR); }
static void report(const char *o, uint32_t m, uint32_t lo, uint32_t hi, uint32_t s) { (void)lo; (void)hi; printf("%-16s %6.2f M instructions, stack %5lu B\n", o, (m & 0xFFFFFFu) * 40.0 / 1e6, (unsigned long)s); }
#define BENCH_N 5
#include "bench_common.h"
int main(void) { SYST_RVR = 0xFFFFFF; SYST_CVR = 0; SYST_CSR = 5; int r = bench_all(); puts(r ? "KEY MISMATCH" : "keys match"); return r; }
