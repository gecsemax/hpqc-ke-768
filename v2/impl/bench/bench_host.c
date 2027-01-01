/* SPDX-License-Identifier: Apache-2.0 -- host timing in ns. NOT representative of an ECU. */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <time.h>
#include <stdint.h>
static uint32_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint32_t)((uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec); }
static uint32_t stack_probe(void (*f)(void)) { f(); return 0; }
static void report(const char *o, uint32_t m, uint32_t lo, uint32_t hi, uint32_t s) { (void)s; printf("%-16s median %7.1f us  (min %.1f, max %.1f)\n", o, m / 1e3, lo / 1e3, hi / 1e3); }
#define BENCH_N 501
#include "bench_common.h"
int main(void) { int r = bench_all(); puts(r ? "KEY MISMATCH" : "keys match"); return r; }
