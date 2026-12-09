CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -g
SRC     = src/main.c src/debugger.c src/breakpoints.c src/memory.c \
          src/registers.c src/disasm.c
HDR     = src/debugger.h src/disasm.h
BIN     = dbg
TESTS   = tests/hello tests/counter tests/sample

all: $(BIN) $(TESTS)

$(BIN): $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(SRC) -o $@

# Test programs written in assembly
tests/%: tests/%.asm
	nasm -f elf64 $< -o tests/$*.o
	ld tests/$*.o -o $@

# Test program in C: no optimisation, fixed addresses (no PIE) and frame
# pointers kept, so the code is easy to follow in the debugger.
tests/sample: tests/sample.c
	$(CC) -O0 -fno-omit-frame-pointer -no-pie -fno-pie $< -o $@

tests/test_disasm: tests/test_disasm.c src/disasm.c src/disasm.h
	$(CC) $(CFLAGS) tests/test_disasm.c src/disasm.c -o $@

test: tests/test_disasm
	./tests/test_disasm

clean:
	rm -f $(BIN) tests/*.o $(TESTS) tests/test_disasm

.PHONY: all clean test
