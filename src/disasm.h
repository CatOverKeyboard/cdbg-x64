#ifndef DISASM_H
#define DISASM_H

#include <stddef.h>
#include <stdint.h>

// Decodes one instruction at `addr` into text, e.g. "mov rax, 0x1".
// Returns its length in bytes; unsupported instructions count as 1 byte.
size_t disasm_one(const uint8_t *code, size_t len, uint64_t addr,
                  char *out, size_t outsz);

#endif
