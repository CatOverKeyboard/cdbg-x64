CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -g
SRC     = src/main.c src/debugger.c src/breakpoints.c src/memory.c src/registers.c
BIN     = dbg
TESTS   = tests/hello tests/counter

all: $(BIN) $(TESTS)

$(BIN): $(SRC) src/debugger.h
	$(CC) $(CFLAGS) $(SRC) -o $@

tests/%: tests/%.asm
	nasm -f elf64 $< -o tests/$*.o
	ld tests/$*.o -o $@

clean:
	rm -f $(BIN) tests/*.o $(TESTS)

.PHONY: all clean
