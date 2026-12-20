CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -g
SRC     = src/main.c src/debugger.c src/breakpoints.c src/memory.c \
          src/registers.c src/disasm.c src/symbols.c \
          src/backtrace.c
HDR     = src/debugger.h src/disasm.h
BIN     = dbg
TESTS   = tests/hello tests/counter tests/sample tests/loop

all: $(BIN) $(TESTS)

$(BIN): $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(SRC) -o $@

tests/%: tests/%.asm
	nasm -f elf64 $< -o tests/$*.o
	ld tests/$*.o -o $@

tests/sample tests/loop: tests/%: tests/%.c
	$(CC) -O0 -fno-omit-frame-pointer -no-pie -fno-pie $< -o $@

tests/test_disasm: tests/test_disasm.c src/disasm.c src/disasm.h
	$(CC) $(CFLAGS) tests/test_disasm.c src/disasm.c -o $@

test: all tests/test_disasm
	./tests/test_disasm
	sh tests/run_tests.sh

clean:
	rm -f $(BIN) tests/*.o $(TESTS) tests/test_disasm

.PHONY: all clean test
