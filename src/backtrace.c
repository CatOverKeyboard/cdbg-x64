#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>

#include "debugger.h"

#define MAX_FRAMES 64

static int read_u64(struct debugger *dbg, uint64_t addr, uint64_t *out) {
    return mem_read_clean(dbg, addr, (uint8_t *)out, 8);
}

static int is_return_address(struct debugger *dbg, uint64_t ret) {
    uint8_t b[7];
    if (!sym_by_addr(&dbg->symbols, ret) || mem_read_clean(dbg, ret - 7, b, 7) < 0) {
        return 0;
    }
    return b[2] == 0xE8
           || (b[5] == 0xFF && (b[6] & 0x38) == 0x10)
           || (b[4] == 0xFF && (b[5] & 0x38) == 0x10)
           || (b[1] == 0xFF && (b[2] & 0x38) == 0x10);
}

static int in_main(struct debugger *dbg, uint64_t pc) {
    const struct symbol *s = sym_by_addr(&dbg->symbols, pc);
    return s && strcmp(s->name, "main") == 0;
}

static void print_frame(struct debugger *dbg, int n, uint64_t pc) {
    char name[96];
    sym_format(&dbg->symbols, pc, name, sizeof name);
    printf("#%-2d 0x%llx in %s\n", n, (unsigned long long)pc, name[0] ? name : "??");
}

static int prologue_state(struct debugger *dbg, uint64_t pc) {
    const struct symbol *s = sym_by_addr(&dbg->symbols, pc);
    uint8_t code[8];
    if (!s || mem_read_clean(dbg, s->addr, code, sizeof code) < 0) {
        return 2;
    }
    size_t push = memcmp(code, "\xf3\x0f\x1e\xfa", 4) == 0 ? 4 : 0;
    if (code[push] != 0x55 || memcmp(code + push + 1, "\x48\x89\xe5", 3) != 0) {
        return 2;
    }
    uint64_t off = pc - s->addr;
    if (off <= push) return 0;
    if (off == push + 1) return 1;
    return 2;
}

void cmd_backtrace(struct debugger *dbg) {
    uint64_t pc, rsp, rbp, ret, slot;
    reg_get(dbg->pid, "rip", &pc);
    reg_get(dbg->pid, "rsp", &rsp);
    reg_get(dbg->pid, "rbp", &rbp);
    print_frame(dbg, 0, pc);
    if (in_main(dbg, pc)) {
        return;
    }

    int n = 1;
    uint8_t op;
    if (!sym_by_addr(&dbg->symbols, pc)) {
        for (slot = rsp; slot < rsp + 0x4000; slot += 8) {
            if (read_u64(dbg, slot, &ret) == 0 && is_return_address(dbg, ret)) {
                break;
            }
        }
        if (slot >= rsp + 0x4000) {
            return;
        }
        print_frame(dbg, n++, ret);
        if (in_main(dbg, ret)) {
            return;
        }
        uint64_t s2;
        for (s2 = slot + 8; s2 < slot + 0x4000; s2 += 8) {
            if (read_u64(dbg, s2, &ret) == 0 && is_return_address(dbg, ret)) {
                break;
            }
        }
        if (s2 >= slot + 0x4000) {
            return;
        }
        rbp = s2 - 8;
    } else if (mem_read_clean(dbg, pc, &op, 1) == 0 && op == 0xC3) {
        if (read_u64(dbg, rsp, &ret) != 0 || !is_return_address(dbg, ret)) {
            return;
        }
        print_frame(dbg, n++, ret);
        if (in_main(dbg, ret)) {
            return;
        }
    } else {
        int state = prologue_state(dbg, pc);
        if (state < 2) {
            if (read_u64(dbg, rsp + (state == 1 ? 8 : 0), &ret) != 0
                || !is_return_address(dbg, ret)) {
                return;
            }
            print_frame(dbg, n++, ret);
            if (in_main(dbg, ret)) {
                return;
            }
        }
    }
    while (n < MAX_FRAMES && rbp != 0) {
        if (read_u64(dbg, rbp + 8, &ret) != 0 || !is_return_address(dbg, ret)) {
            break;
        }
        print_frame(dbg, n++, ret);
        if (in_main(dbg, ret)) {
            break;
        }
        uint64_t next;
        if (read_u64(dbg, rbp, &next) != 0 || next <= rbp) {
            break;
        }
        rbp = next;
    }
}
