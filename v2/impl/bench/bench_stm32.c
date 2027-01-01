/* SPDX-License-Identifier: Apache-2.0
 * On-target benchmark for STM32 (NUCLEO-G474RE, H7, ...) -- real CPU cycles via DWT.
 *
 * STM32CubeIDE: create a project for the board, set the system clock (G474: 170 MHz),
 * enable LPUART1 (printf over ST-LINK), add include/, src/, third_party/ and this file,
 * add the DEFS from the Makefile, stack >= 24 KB, build -O3, and call
 * hpqc_bench_main(SystemCoreClock) from main() after the clock set-up.
 * Record: board, clock, flash wait states, cache/ART/CCM setting, compiler, flags.
 * STATUS: compiles for Cortex-M4/M7; NOT yet run on hardware. */
#include <stdio.h>
#include "bench_cortexm.h"
#define DEMCR (*(volatile uint32_t *)0xE000EDFCu)
#define DWT_CTRL (*(volatile uint32_t *)0xE0001000u)
#define DWT_CYCCNT (*(volatile uint32_t *)0xE0001004u)
#define DWT_LAR (*(volatile uint32_t *)0xE0001FB0u)   /* needed on Cortex-M7 */
static uint32_t mhz = 1;
static uint32_t now(void) { return DWT_CYCCNT; }
/* integer printing: newlib-nano has no %f by default */
static void report(const char *o, uint32_t m, uint32_t lo, uint32_t hi, uint32_t s) {
  printf("%s;%lu;%lu;%lu;%lu;%lu\r\n", o, (unsigned long)m, (unsigned long)lo, (unsigned long)hi, (unsigned long)(m / mhz), (unsigned long)s); }
#include "bench_common.h"
int hpqc_bench_main(uint32_t core_hz) {
  int r; mhz = core_hz / 1000000u; if (!mhz) mhz = 1;
  DEMCR |= 1u << 24; DWT_LAR = 0xC5ACCE55u; DWT_CYCCNT = 0; DWT_CTRL |= 1u;
  printf("operation;median_cycles;min;max;median_us;stack_bytes\r\n");
  r = bench_all(); printf(r ? "KEY MISMATCH - discard results\r\n" : "keys match\r\n"); return r;
}
