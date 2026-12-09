// Disassembler for a subset of x86-64 instructions (see README).

#include <stdio.h>
#include <string.h>

#include "disasm.h"

static const char *R64[16] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                              "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
static const char *R32[16] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
                              "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};
static const char *R16[16] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
                              "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"};
static const char *R8[16] = {"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
                             "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"};
// Without a REX prefix, 8-bit registers 4-7 mean the old high-byte registers.
static const char *R8_LEGACY[8] = {"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"};

static const char *CC[16] = {"o", "no", "b", "ae", "e", "ne", "be", "a",
                             "s", "ns", "p", "np", "l", "ge", "le", "g"};
static const char *ALU[8] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
static const char *SHIFT[8] = {"rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"};
static const char *GROUP3[8] = {"test", "test", "not", "neg", "mul", "imul", "div", "idiv"};

// Decoder state for one instruction.
struct dctx {
    const uint8_t *code;
    size_t len;
    size_t pos;         // next byte to read
    uint64_t addr;      // address of the first byte
    int rex;            // REX byte, 0 if absent
    int opsize16;       // 0x66 prefix seen
    int rep;            // 0xF3 prefix seen
    int err;            // ran out of bytes or unsupported encoding
    int riprel;         // instruction has a [rip+disp] operand
    int32_t rip_disp;
    int modrm_reg;      // ModRM.reg, raw 3 bits (opcode extension)
    const char *seg;    // "fs" or "gs" segment prefix, NULL if absent
};

// A decoded ModRM r/m operand.
struct rm_operand {
    int is_reg;
    int reg;            // register number 0-15 if is_reg
    char mem[64];       // "[rbp-0x8]" etc. if memory
};

// ---------- reading bytes ----------

static uint8_t get8(struct dctx *c) {
    if (c->pos >= c->len) {
        c->err = 1;
        return 0;
    }
    return c->code[c->pos++];
}

static uint16_t get16(struct dctx *c) {
    uint16_t lo = get8(c);
    return (uint16_t)(lo | (get8(c) << 8));
}

static uint32_t get32(struct dctx *c) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        v |= (uint32_t)get8(c) << (8 * i);
    }
    return v;
}

static uint64_t get64(struct dctx *c) {
    uint64_t lo = get32(c);
    return lo | ((uint64_t)get32(c) << 32);
}

// ---------- helpers ----------

static int rex_w(const struct dctx *c) { return (c->rex & 8) != 0; }
static int rex_r(const struct dctx *c) { return (c->rex & 4) ? 8 : 0; }
static int rex_x(const struct dctx *c) { return (c->rex & 2) ? 8 : 0; }
static int rex_b(const struct dctx *c) { return (c->rex & 1) ? 8 : 0; }

// Operand size for ordinary instructions: 64 with REX.W, 16 with 0x66, else 32.
static int opsize(const struct dctx *c) {
    if (rex_w(c)) return 64;
    if (c->opsize16) return 16;
    return 32;
}

static const char *reg_name(const struct dctx *c, int num, int size) {
    switch (size) {
    case 8:  return (c->rex || num >= 8) ? R8[num] : R8_LEGACY[num];
    case 16: return R16[num];
    case 32: return R32[num];
    default: return R64[num];
    }
}

static const char *size_name(int size) {
    switch (size) {
    case 8:  return "byte";
    case 16: return "word";
    case 32: return "dword";
    default: return "qword";
    }
}

// Signed hex: 0x10, -0x8.
static void fmt_signed(char *buf, size_t n, int64_t v) {
    if (v < 0) {
        snprintf(buf, n, "-0x%llx", (unsigned long long)(-(uint64_t)v));
    } else {
        snprintf(buf, n, "0x%llx", (unsigned long long)v);
    }
}

// Unsigned hex, cut to the operand size.
static void fmt_unsigned(char *buf, size_t n, uint64_t v, int size) {
    if (size < 64) {
        v &= (1ULL << size) - 1;
    }
    snprintf(buf, n, "0x%llx", (unsigned long long)v);
}

// Immediate of the operand size (imm16 or imm32; 64-bit ops use a
// sign-extended imm32).
static int64_t get_imm(struct dctx *c, int size) {
    if (size == 16) return (int16_t)get16(c);
    if (size == 8) return (int8_t)get8(c);
    return (int32_t)get32(c);
}

// ---------- ModRM / SIB ----------

// Reads ModRM (and SIB/displacement). Returns the reg field with REX.R
// applied; the raw 3-bit reg field is kept in c->modrm_reg.
static int read_modrm(struct dctx *c, struct rm_operand *rm) {
    uint8_t m = get8(c);
    int mod = m >> 6;
    int reg = (m >> 3) & 7;
    int r = m & 7;
    c->modrm_reg = reg;

    if (mod == 3) {
        rm->is_reg = 1;
        rm->reg = r | rex_b(c);
        return reg | rex_r(c);
    }
    rm->is_reg = 0;

    const char *base = NULL;
    char index[24] = "";
    int32_t disp = 0;
    int has_disp = 0;

    if (r == 4) {
        // SIB byte follows.
        uint8_t sib = get8(c);
        int scale = 1 << (sib >> 6);
        int idx = ((sib >> 3) & 7) | rex_x(c);
        int b = sib & 7;
        if (idx != 4) {   // index 4 (rsp) means "no index"
            if (scale == 1) {
                snprintf(index, sizeof index, "%s", R64[idx]);
            } else {
                snprintf(index, sizeof index, "%s*%d", R64[idx], scale);
            }
        }
        if (b == 5 && mod == 0) {
            disp = (int32_t)get32(c);   // no base, only disp32
            has_disp = 1;
        } else {
            base = R64[b | rex_b(c)];
        }
    } else if (r == 5 && mod == 0) {
        // [rip + disp32]: relative to the end of the instruction.
        disp = (int32_t)get32(c);
        c->riprel = 1;
        c->rip_disp = disp;
        char d[24];
        fmt_signed(d, sizeof d, disp);
        snprintf(rm->mem, sizeof rm->mem, "[rip%s%s]", disp < 0 ? "" : "+", d);
        return reg | rex_r(c);
    } else {
        base = R64[r | rex_b(c)];
    }

    if (mod == 1) {
        disp = (int8_t)get8(c);
        has_disp = 1;
    } else if (mod == 2) {
        disp = (int32_t)get32(c);
        has_disp = 1;
    }

    // Build "[base+index*scale+disp]".
    char out[64] = "[";
    if (base) {
        strcat(out, base);
    }
    if (index[0]) {
        if (base) strcat(out, "+");
        strcat(out, index);
    }
    if (has_disp && (disp != 0 || (!base && !index[0]))) {
        char d[24];
        if (!base && !index[0]) {
            snprintf(d, sizeof d, "0x%x", (uint32_t)disp);
        } else {
            fmt_signed(d, sizeof d, disp);
            if (disp >= 0) strcat(out, "+");
        }
        strcat(out, d);
    }
    strcat(out, "]");
    // fs:/gs: are used for thread-local data, e.g. gcc's stack protector
    // reads its canary from fs:[0x28].
    snprintf(rm->mem, sizeof rm->mem, "%s%s%s", c->seg ? c->seg : "",
             c->seg ? ":" : "", out);
    return reg | rex_r(c);
}

// Text of an r/m operand: a register, or "dword ptr [..]".
// size 0 means "memory without a size" (used by lea).
static const char *rm_text(const struct dctx *c, const struct rm_operand *rm,
                           int size, char *buf, size_t n) {
    if (rm->is_reg) {
        return reg_name(c, rm->reg, size ? size : 64);
    }
    if (size == 0) {
        snprintf(buf, n, "%s", rm->mem);
    } else {
        snprintf(buf, n, "%s ptr %s", size_name(size), rm->mem);
    }
    return buf;
}

// ---------- the decoder ----------

// Decodes the two-byte opcodes 0F xx.
static void decode_0f(struct dctx *c, char *t, size_t tn) {
    uint8_t op = get8(c);
    struct rm_operand rm;
    char mb[80];
    int reg, size = opsize(c);

    if (op == 0x05) {
        snprintf(t, tn, "syscall");
    } else if (op == 0x0B) {
        snprintf(t, tn, "ud2");
    } else if (op == 0x1E && c->rep) {
        // F3 0F 1E FA = endbr64 (added by gcc at the start of functions)
        if (get8(c) == 0xFA) {
            snprintf(t, tn, "endbr64");
        } else {
            c->err = 1;
        }
    } else if (op == 0x1F) {
        read_modrm(c, &rm);
        snprintf(t, tn, "nop %s", rm_text(c, &rm, size, mb, sizeof mb));
    } else if (op >= 0x40 && op <= 0x4F) {
        reg = read_modrm(c, &rm);
        snprintf(t, tn, "cmov%s %s, %s", CC[op & 0xF], reg_name(c, reg, size),
                 rm_text(c, &rm, size, mb, sizeof mb));
    } else if (op >= 0x80 && op <= 0x8F) {
        int32_t rel = (int32_t)get32(c);
        snprintf(t, tn, "j%s 0x%llx", CC[op & 0xF],
                 (unsigned long long)(c->addr + c->pos + rel));
    } else if (op >= 0x90 && op <= 0x9F) {
        read_modrm(c, &rm);
        snprintf(t, tn, "set%s %s", CC[op & 0xF], rm_text(c, &rm, 8, mb, sizeof mb));
    } else if (op == 0xAF) {
        reg = read_modrm(c, &rm);
        snprintf(t, tn, "imul %s, %s", reg_name(c, reg, size),
                 rm_text(c, &rm, size, mb, sizeof mb));
    } else if (op == 0xB6 || op == 0xB7 || op == 0xBE || op == 0xBF) {
        reg = read_modrm(c, &rm);
        int src = (op & 1) ? 16 : 8;
        snprintf(t, tn, "%s %s, %s", op < 0xBE ? "movzx" : "movsx",
                 reg_name(c, reg, size), rm_text(c, &rm, src, mb, sizeof mb));
    } else {
        c->err = 1;
    }
}

size_t disasm_one(const uint8_t *code, size_t len, uint64_t addr,
                  char *out, size_t outsz) {
    struct dctx c = {.code = code, .len = len, .addr = addr};
    char t[160] = "";
    char mb[80], ib[32];
    struct rm_operand rm;
    int reg, size;

    // Prefixes, then optional REX. 0x2E/0x3E (cs/ds) are ignored in 64-bit
    // mode; gcc uses them only to pad long nop instructions.
    for (;;) {
        if (c.pos >= len) break;
        uint8_t p = code[c.pos];
        if (p == 0x66) c.opsize16 = 1;
        else if (p == 0xF3) c.rep = 1;
        else if (p == 0x64) c.seg = "fs";
        else if (p == 0x65) c.seg = "gs";
        else if (p != 0x2E && p != 0x3E) break;
        c.pos++;
    }
    if (c.pos < len && (code[c.pos] & 0xF0) == 0x40) {
        c.rex = code[c.pos++];
    }

    uint8_t op = get8(&c);
    size = opsize(&c);

    if (op < 0x40 && (op & 7) < 6) {
        // add/or/adc/sbb/and/sub/xor/cmp in six forms.
        const char *mn = ALU[op >> 3];
        switch (op & 7) {
        case 0:   // r/m8, r8
            reg = read_modrm(&c, &rm);
            snprintf(t, sizeof t, "%s %s, %s", mn, rm_text(&c, &rm, 8, mb, sizeof mb),
                     reg_name(&c, reg, 8));
            break;
        case 1:   // r/m, r
            reg = read_modrm(&c, &rm);
            snprintf(t, sizeof t, "%s %s, %s", mn, rm_text(&c, &rm, size, mb, sizeof mb),
                     reg_name(&c, reg, size));
            break;
        case 2:   // r8, r/m8
            reg = read_modrm(&c, &rm);
            snprintf(t, sizeof t, "%s %s, %s", mn, reg_name(&c, reg, 8),
                     rm_text(&c, &rm, 8, mb, sizeof mb));
            break;
        case 3:   // r, r/m
            reg = read_modrm(&c, &rm);
            snprintf(t, sizeof t, "%s %s, %s", mn, reg_name(&c, reg, size),
                     rm_text(&c, &rm, size, mb, sizeof mb));
            break;
        case 4:   // al, imm8
            fmt_signed(ib, sizeof ib, (int8_t)get8(&c));
            snprintf(t, sizeof t, "%s al, %s", mn, ib);
            break;
        case 5:   // eax/rax, imm32
            fmt_signed(ib, sizeof ib, get_imm(&c, size));
            snprintf(t, sizeof t, "%s %s, %s", mn, reg_name(&c, 0, size), ib);
            break;
        }
    } else if (op >= 0x50 && op <= 0x57) {
        snprintf(t, sizeof t, "push %s", R64[(op & 7) | rex_b(&c)]);
    } else if (op >= 0x58 && op <= 0x5F) {
        snprintf(t, sizeof t, "pop %s", R64[(op & 7) | rex_b(&c)]);
    } else if (op == 0x63) {
        reg = read_modrm(&c, &rm);
        snprintf(t, sizeof t, "movsxd %s, %s", reg_name(&c, reg, size),
                 rm_text(&c, &rm, 32, mb, sizeof mb));
    } else if (op == 0x68 || op == 0x6A) {
        fmt_signed(ib, sizeof ib, op == 0x68 ? (int32_t)get32(&c) : (int8_t)get8(&c));
        snprintf(t, sizeof t, "push %s", ib);
    } else if (op == 0x69 || op == 0x6B) {
        reg = read_modrm(&c, &rm);
        fmt_signed(ib, sizeof ib, op == 0x69 ? get_imm(&c, size) : (int8_t)get8(&c));
        snprintf(t, sizeof t, "imul %s, %s, %s", reg_name(&c, reg, size),
                 rm_text(&c, &rm, size, mb, sizeof mb), ib);
    } else if (op >= 0x70 && op <= 0x7F) {
        int8_t rel = (int8_t)get8(&c);
        snprintf(t, sizeof t, "j%s 0x%llx", CC[op & 0xF],
                 (unsigned long long)(addr + c.pos + rel));
    } else if (op == 0x80 || op == 0x81 || op == 0x83) {
        int sz = op == 0x80 ? 8 : size;
        read_modrm(&c, &rm);
        int64_t imm = op == 0x81 ? get_imm(&c, sz) : (int8_t)get8(&c);
        fmt_signed(ib, sizeof ib, imm);
        snprintf(t, sizeof t, "%s %s, %s", ALU[c.modrm_reg],
                 rm_text(&c, &rm, sz, mb, sizeof mb), ib);
    } else if (op >= 0x84 && op <= 0x8B) {
        // 84/85 test, 86/87 xchg, 88/89 mov r/m,r, 8A/8B mov r,r/m
        static const char *names[] = {"test", "test", "xchg", "xchg",
                                      "mov", "mov", "mov", "mov"};
        int sz = (op & 1) ? size : 8;
        reg = read_modrm(&c, &rm);
        const char *a = rm_text(&c, &rm, sz, mb, sizeof mb);
        const char *b = reg_name(&c, reg, sz);
        if (op == 0x8A || op == 0x8B) {
            snprintf(t, sizeof t, "mov %s, %s", b, a);
        } else {
            snprintf(t, sizeof t, "%s %s, %s", names[op - 0x84], a, b);
        }
    } else if (op == 0x8D) {
        reg = read_modrm(&c, &rm);
        if (rm.is_reg) {
            c.err = 1;
        }
        snprintf(t, sizeof t, "lea %s, %s", reg_name(&c, reg, size), rm.mem);
    } else if (op == 0x90) {
        snprintf(t, sizeof t, c.rep ? "pause" : "nop");
    } else if (op == 0x98) {
        snprintf(t, sizeof t, rex_w(&c) ? "cdqe" : c.opsize16 ? "cbw" : "cwde");
    } else if (op == 0x99) {
        snprintf(t, sizeof t, rex_w(&c) ? "cqo" : c.opsize16 ? "cwd" : "cdq");
    } else if (op == 0xA8) {
        fmt_unsigned(ib, sizeof ib, get8(&c), 8);
        snprintf(t, sizeof t, "test al, %s", ib);
    } else if (op == 0xA9) {
        fmt_signed(ib, sizeof ib, get_imm(&c, size));
        snprintf(t, sizeof t, "test %s, %s", reg_name(&c, 0, size), ib);
    } else if (op >= 0xB0 && op <= 0xB7) {
        fmt_unsigned(ib, sizeof ib, get8(&c), 8);
        snprintf(t, sizeof t, "mov %s, %s", reg_name(&c, (op & 7) | rex_b(&c), 8), ib);
    } else if (op >= 0xB8 && op <= 0xBF) {
        // The only instruction with a full 64-bit immediate.
        uint64_t imm = size == 64 ? get64(&c) : size == 16 ? get16(&c) : get32(&c);
        fmt_unsigned(ib, sizeof ib, imm, size);
        snprintf(t, sizeof t, "mov %s, %s", reg_name(&c, (op & 7) | rex_b(&c), size), ib);
    } else if (op == 0xC0 || op == 0xC1 || (op >= 0xD0 && op <= 0xD3)) {
        int sz = (op & 1) ? size : 8;
        read_modrm(&c, &rm);
        const char *count;
        if (op <= 0xC1) {
            fmt_unsigned(ib, sizeof ib, get8(&c), 8);
            count = ib;
        } else {
            count = op <= 0xD1 ? "1" : "cl";
        }
        snprintf(t, sizeof t, "%s %s, %s", SHIFT[c.modrm_reg],
                 rm_text(&c, &rm, sz, mb, sizeof mb), count);
    } else if (op == 0xC2) {
        fmt_unsigned(ib, sizeof ib, get16(&c), 16);
        snprintf(t, sizeof t, "ret %s", ib);
    } else if (op == 0xC3) {
        snprintf(t, sizeof t, "ret");
    } else if (op == 0xC6 || op == 0xC7) {
        int sz = op == 0xC6 ? 8 : size;
        read_modrm(&c, &rm);
        if (c.modrm_reg != 0) {
            c.err = 1;
        }
        int64_t imm = get_imm(&c, sz);
        if (sz == 64) {
            fmt_signed(ib, sizeof ib, imm);
        } else {
            fmt_unsigned(ib, sizeof ib, (uint64_t)imm, sz);
        }
        snprintf(t, sizeof t, "mov %s, %s", rm_text(&c, &rm, sz, mb, sizeof mb), ib);
    } else if (op == 0xC9) {
        snprintf(t, sizeof t, "leave");
    } else if (op == 0xCC) {
        snprintf(t, sizeof t, "int3");
    } else if (op == 0xCD) {
        fmt_unsigned(ib, sizeof ib, get8(&c), 8);
        snprintf(t, sizeof t, "int %s", ib);
    } else if (op == 0xE8 || op == 0xE9) {
        int32_t rel = (int32_t)get32(&c);
        snprintf(t, sizeof t, "%s 0x%llx", op == 0xE8 ? "call" : "jmp",
                 (unsigned long long)(addr + c.pos + rel));
    } else if (op == 0xEB) {
        int8_t rel = (int8_t)get8(&c);
        snprintf(t, sizeof t, "jmp 0x%llx", (unsigned long long)(addr + c.pos + rel));
    } else if (op == 0xF4) {
        snprintf(t, sizeof t, "hlt");
    } else if (op == 0xF6 || op == 0xF7) {
        int sz = op == 0xF6 ? 8 : size;
        read_modrm(&c, &rm);
        const char *a = rm_text(&c, &rm, sz, mb, sizeof mb);
        if (c.modrm_reg <= 1) {
            fmt_signed(ib, sizeof ib, get_imm(&c, sz));
            snprintf(t, sizeof t, "test %s, %s", a, ib);
        } else {
            snprintf(t, sizeof t, "%s %s", GROUP3[c.modrm_reg], a);
        }
    } else if (op == 0xFE) {
        read_modrm(&c, &rm);
        if (c.modrm_reg > 1) {
            c.err = 1;
        }
        snprintf(t, sizeof t, "%s %s", c.modrm_reg == 0 ? "inc" : "dec",
                 rm_text(&c, &rm, 8, mb, sizeof mb));
    } else if (op == 0xFF) {
        read_modrm(&c, &rm);
        switch (c.modrm_reg) {
        case 0: snprintf(t, sizeof t, "inc %s", rm_text(&c, &rm, size, mb, sizeof mb)); break;
        case 1: snprintf(t, sizeof t, "dec %s", rm_text(&c, &rm, size, mb, sizeof mb)); break;
        case 2: snprintf(t, sizeof t, "call %s", rm_text(&c, &rm, 64, mb, sizeof mb)); break;
        case 4: snprintf(t, sizeof t, "jmp %s", rm_text(&c, &rm, 64, mb, sizeof mb)); break;
        case 6: snprintf(t, sizeof t, "push %s", rm_text(&c, &rm, 64, mb, sizeof mb)); break;
        default: c.err = 1;
        }
    } else if (op == 0x0F) {
        decode_0f(&c, t, sizeof t);
    } else {
        c.err = 1;
    }

    if (c.err || len == 0) {
        snprintf(out, outsz, "(unknown) db 0x%02x", len ? code[0] : 0);
        return 1;
    }
    if (c.riprel) {
        // Show the real address that [rip+disp] points to.
        size_t n = strlen(t);
        snprintf(t + n, sizeof t - n, "  # 0x%llx",
                 (unsigned long long)(addr + c.pos + c.rip_disp));
    }
    snprintf(out, outsz, "%s", t);
    return c.pos;
}
