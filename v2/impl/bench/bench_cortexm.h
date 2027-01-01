/* SPDX-License-Identifier: Apache-2.0 -- stack painting for Cortex-M */
#include <stdint.h>
#define PAINT 48000u
__attribute__((noinline)) static uint32_t stack_probe(void (*f)(void)) {
  uint32_t sp; __asm__ volatile("mov %0, sp" : "=r"(sp));
  volatile uint32_t *lo = (volatile uint32_t *)((sp - PAINT) & ~3u), *p = lo;
  while ((uint32_t)p < sp - 64u) *p++ = 0xA5A5A5A5u;
  f();
  for (p = lo; (uint32_t)p < sp && *p == 0xA5A5A5A5u;) p++;
  return sp - (uint32_t)p;
}
