/* SPDX-License-Identifier: Apache-2.0 -- start-up code for QEMU mps2-an386 */
#include <stdint.h>
#include <stdlib.h>
extern uint32_t _estack, _sidata, _sdata, _edata, _sbss, _ebss;
extern void initialise_monitor_handles(void);
int main(void);
void _init(void) {} 
void _fini(void) {}
void Reset_Handler(void) {
  uint32_t *s = &_sidata, *d = &_sdata; while (d < &_edata) *d++ = *s++;
  for (d = &_sbss; d < &_ebss;) *d++ = 0;
  initialise_monitor_handles(); exit(main());
}
static void Fault(void) { for (;;) __asm__ volatile("bkpt 1"); }
__attribute__((section(".vectors"), used)) void (*const vec[16])(void) = {
  (void (*)(void))&_estack, Reset_Handler, Fault, Fault, Fault, Fault, Fault, 0, 0, 0, 0, Fault, Fault, 0, Fault, Fault };
