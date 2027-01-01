# HPQC-KE/768 v2 reference implementation
#   make test     functional + interoperability + negative tests
#   make asan     same under AddressSanitizer / UBSan
#   make bench    host timing (NOT representative of an ECU)
#   make qemu     run the tests on an emulated Cortex-M4 (function only, no timing)
#   make icount   instruction counts and stack on the emulated Cortex-M4
#   make size     Cortex-M4 code size
CC      ?= cc
MLK      = third_party/mlkem-native
MC       = third_party/monocypher
DEFS     = -DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NAMESPACE_PREFIX=hpqc_mlk -DMLK_CONFIG_NO_RANDOMIZED_API
INC      = -Iinclude -I$(MLK) -I$(MC) -Itest
WARN     = -std=c99 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror
LIB      = src/hpqc_ke.c src/hpqc_sha3.c src/xwing.c src/hpqc_isotp.c
DEP      = $(MLK)/mlkem_native.c $(MC)/monocypher.c
HDR      = $(wildcard include/*.h test/*.h)
TEST     = -DHPQC_TEST_SUITES
ARM      = arm-none-eabi-gcc
ARMF     = -mcpu=cortex-m4 -mthumb -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections $(DEFS) $(INC)

all: test
build: ; mkdir -p build
build/test: $(LIB) $(DEP) $(HDR) test/test_hpqc.c | build
	$(CC) -O2 $(WARN) $(DEFS) $(TEST) $(INC) -c src/hpqc_ke.c -o build/ke.o
	$(CC) -O2 $(DEFS) $(TEST) $(INC) build/ke.o $(filter-out src/hpqc_ke.c,$(LIB)) $(DEP) test/test_hpqc.c -o $@
test: build/test ; ./build/test
warn: ; for f in $(LIB); do $(CC) -O2 $(WARN) $(DEFS) $(INC) -fsyntax-only $$f || exit 1; done
asan: | build
	$(CC) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $(DEFS) $(TEST) $(INC) $(LIB) $(DEP) test/test_hpqc.c -o build/asan && ./build/asan
bench: | build
	$(CC) -O3 $(DEFS) $(INC) $(LIB) $(DEP) bench/bench_host.c -o build/bench && ./build/bench
build/qemu.elf: $(LIB) $(DEP) $(HDR) test/test_hpqc.c bench/mps2.ld | build
	$(ARM) $(ARMF) $(TEST) --specs=rdimon.specs -nostartfiles -Tbench/mps2.ld bench/startup_qemu.c $(LIB) $(DEP) test/test_hpqc.c -lc -lrdimon -o $@
qemu: build/qemu.elf
	qemu-system-arm -M mps2-an386 -nographic -semihosting-config enable=on,target=native -kernel $<
build/qbench.elf: $(LIB) $(DEP) $(HDR) $(wildcard bench/*) | build
	$(ARM) $(ARMF) -O3 --specs=rdimon.specs -nostartfiles -Tbench/mps2.ld bench/startup_qemu.c $(LIB) $(DEP) bench/bench_qemu.c -lc -lrdimon -o $@
icount: build/qbench.elf
	qemu-system-arm -M mps2-an386 -nographic -icount shift=0 -semihosting-config enable=on,target=native -kernel $<
stm32-check: | build
	$(ARM) $(ARMF) -O3 -c bench/bench_stm32.c -o build/bench_m4.o
	$(ARM) $(ARMF) -mcpu=cortex-m7 -O3 -c bench/bench_stm32.c -o build/bench_m7.o
size: | build
	for f in $(LIB) $(DEP); do $(ARM) $(ARMF) -c $$f -o build/$$(basename $$f .c).m4.o; done
	arm-none-eabi-size build/*.m4.o
clean: ; rm -rf build
.PHONY: all test warn asan bench qemu icount stm32-check size clean
