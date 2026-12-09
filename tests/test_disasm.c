// Disassembler tests. Run with `make test`.
#include <stdio.h>
#include <string.h>

#include "../src/disasm.h"

struct test_case {
    const char *bytes;      // hex, no spaces
    unsigned long long addr;
    const char *expected;
    size_t expected_len;
};

static const struct test_case cases[] = {
    // simple and register-to-register
    {"90",                   0x401000, "nop", 1},
    {"c3",                   0x401000, "ret", 1},
    {"cc",                   0x401000, "int3", 1},
    {"c9",                   0x401000, "leave", 1},
    {"0f05",                 0x401000, "syscall", 2},
    {"f30f1efa",             0x401000, "endbr64", 4},
    {"55",                   0x401000, "push rbp", 1},
    {"4157",                 0x401000, "push r15", 2},
    {"5d",                   0x401000, "pop rbp", 1},
    {"4889e5",               0x401000, "mov rbp, rsp", 3},
    {"89c7",                 0x401000, "mov edi, eax", 2},
    {"31c0",                 0x401000, "xor eax, eax", 2},
    {"84c0",                 0x401000, "test al, al", 2},
    {"4898",                 0x401000, "cdqe", 2},
    // immediates
    {"b801000000",           0x401000, "mov eax, 0x1", 5},
    {"b93c000000",           0x401000, "mov ecx, 0x3c", 5},
    {"48b88877665544332211", 0x401000, "mov rax, 0x1122334455667788", 10},
    {"4883ec10",             0x401000, "sub rsp, 0x10", 4},
    {"4883e4f0",             0x401000, "and rsp, -0x10", 4},
    {"6a05",                 0x401000, "push 0x5", 2},
    // memory operands
    {"48897df8",             0x401000, "mov qword ptr [rbp-0x8], rdi", 4},
    {"8b45fc",               0x401000, "mov eax, dword ptr [rbp-0x4]", 3},
    {"c745f800000000",       0x401000, "mov dword ptr [rbp-0x8], 0x0", 7},
    {"c645ff00",             0x401000, "mov byte ptr [rbp-0x1], 0x0", 4},
    {"0fb600",               0x401000, "movzx eax, byte ptr [rax]", 3},
    {"488d148500000000",     0x401000, "lea rdx, [rax*4]", 8},
    {"8d1400",               0x401000, "lea edx, [rax+rax]", 3},
    {"488b04c8",             0x401000, "mov rax, qword ptr [rax+rcx*8]", 4},
    {"64488b042528000000",   0x401000, "mov rax, qword ptr fs:[0x28]", 9},
    // rip-relative: target = next instruction address + displacement
    {"48ff05f40f0000",       0x401005, "inc qword ptr [rip+0xff4]  # 0x402000", 7},
    {"488d35f80f0000",       0x401001, "lea rsi, [rip+0xff8]  # 0x402000", 7},
    // jumps and calls: target = next instruction address + offset
    {"75f4",                 0x40100f, "jne 0x401005", 2},
    {"ebfe",                 0x401000, "jmp 0x401000", 2},
    {"e800000000",           0x401000, "call 0x401005", 5},
    {"0f8e10000000",         0x401000, "jle 0x401016", 6},
    {"ffe0",                 0x401000, "jmp rax", 2},
    {"ffd0",                 0x401000, "call rax", 2},
    // groups (opcode extension in ModRM.reg)
    {"48ffc9",               0x401000, "dec rcx", 3},
    {"48f7d8",               0x401000, "neg rax", 3},
    {"f7f9",                 0x401000, "idiv ecx", 2},
    {"c0e807",               0x401000, "shr al, 0x7", 3},
    {"d1f8",                 0x401000, "sar eax, 1", 2},
    {"48d3e0",               0x401000, "shl rax, cl", 3},
    {"0f94c0",               0x401000, "sete al", 3},
    {"480fafc2",             0x401000, "imul rax, rdx", 4},
    {"480f4cc1",             0x401000, "cmovl rax, rcx", 4},
    // not supported: must not crash, must say unknown, length 1
    {"0f290424",             0x401000, "(unknown) db 0x0f", 1},
    {"0f",                   0x401000, "(unknown) db 0x0f", 1},   // cut off
};

static size_t parse_hex(const char *hex, unsigned char *out) {
    size_t n = 0;
    for (; hex[0] && hex[1]; hex += 2) {
        unsigned v;
        sscanf(hex, "%2x", &v);
        out[n++] = (unsigned char)v;
    }
    return n;
}

int main(void) {
    int failed = 0;
    size_t total = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < total; i++) {
        unsigned char code[16];
        size_t n = parse_hex(cases[i].bytes, code);
        char out[200];
        size_t len = disasm_one(code, n, cases[i].addr, out, sizeof out);
        if (strcmp(out, cases[i].expected) != 0 || len != cases[i].expected_len) {
            printf("FAIL %s\n  expected: %s (%zu bytes)\n  got:      %s (%zu bytes)\n",
                   cases[i].bytes, cases[i].expected, cases[i].expected_len, out, len);
            failed++;
        }
    }
    printf("disassembler: %zu/%zu passed\n", total - failed, total);
    return failed ? 1 : 0;
}
