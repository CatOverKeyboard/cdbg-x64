#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>

#include "debugger.h"
#include "disasm.h"

int mem_read(pid_t pid, uint64_t addr, uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        uint64_t word_addr = (addr + done) & ~7ULL;
        size_t   offset    = (addr + done) - word_addr;
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)word_addr, NULL);
        if (errno != 0) {
            return -1;
        }
        size_t n = 8 - offset;
        if (n > len - done) {
            n = len - done;
        }
        memcpy(buf + done, (uint8_t *)&word + offset, n);
        done += n;
    }
    return 0;
}

int mem_write(pid_t pid, uint64_t addr, const uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        uint64_t word_addr = (addr + done) & ~7ULL;
        size_t   offset    = (addr + done) - word_addr;
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)word_addr, NULL);
        if (errno != 0) {
            return -1;
        }
        size_t n = 8 - offset;
        if (n > len - done) {
            n = len - done;
        }
        memcpy((uint8_t *)&word + offset, buf + done, n);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)word_addr, (void *)word) < 0) {
            return -1;
        }
        done += n;
    }
    return 0;
}

int mem_read_clean(struct debugger *dbg, uint64_t addr, uint8_t *buf, size_t len) {
    if (mem_read(dbg->pid, addr, buf, len) < 0) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        int bp = bp_find(dbg, addr + i);
        if (bp >= 0) {
            buf[i] = dbg->bps[bp].saved;
        }
    }
    return 0;
}

void cmd_examine(struct debugger *dbg, uint64_t addr, size_t len) {
    uint8_t buf[512];
    if (len > sizeof buf) {
        len = sizeof buf;
    }
    if (mem_read_clean(dbg, addr, buf, len) < 0) {
        printf("Cannot read memory at 0x%llx\n", (unsigned long long)addr);
        return;
    }
    for (size_t i = 0; i < len; i += 16) {
        printf("0x%016llx: ", (unsigned long long)(addr + i));
        for (size_t j = i; j < i + 16 && j < len; j++) {
            printf("%02x ", buf[j]);
        }
        printf("\n");
    }
}

void cmd_disassemble(struct debugger *dbg, uint64_t addr, int count) {
    uint64_t rip = get_rip(dbg->pid);
    for (int i = 0; i < count; i++) {
        uint8_t code[16];
        size_t avail = 15;
        while (avail > 0 && mem_read_clean(dbg, addr, code, avail) < 0) {
            avail--;
        }
        if (avail == 0) {
            printf("Cannot read memory at 0x%llx\n", (unsigned long long)addr);
            return;
        }
        char text[200];
        size_t n = disasm_one(code, avail, addr, text, sizeof text);

        char hex[40] = "";
        for (size_t j = 0; j < n && j < 10; j++) {
            snprintf(hex + 3 * j, sizeof hex - 3 * j, "%02x ", code[j]);
        }
        char where[96], label[110] = "", target[110] = "";
        sym_format(&dbg->symbols, addr, where, sizeof where);
        if (where[0]) {
            snprintf(label, sizeof label, " <%s>", where);
        }
        unsigned long long t;
        if ((text[0] == 'j' || !strncmp(text, "call", 4))
            && sscanf(strchr(text, ' ') ? strchr(text, ' ') : "", " 0x%llx", &t) == 1) {
            sym_format(&dbg->symbols, t, where, sizeof where);
            if (where[0]) {
                snprintf(target, sizeof target, " <%s>", where);
            }
        }
        char place[140];
        snprintf(place, sizeof place, "0x%llx%s:", (unsigned long long)addr, label);
        printf("%s %-30s %-30s %s%s\n", addr == rip ? "=>" : "  ",
               place, hex, text, target);
        addr += n;
    }
}
