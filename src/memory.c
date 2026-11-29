// Reading and writing the traced process's memory.
// ptrace can only read/write one 8-byte word at a time, so these
// functions work word by word and handle unaligned start and end.

#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>

#include "debugger.h"

int mem_read(pid_t pid, uint64_t addr, uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        uint64_t word_addr = (addr + done) & ~7ULL;   // aligned word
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

// Print memory as a hex dump. Breakpoint bytes (0xCC) are shown as the
// original bytes, so the user sees the real program code.
void cmd_examine(struct debugger *dbg, uint64_t addr, size_t len) {
    uint8_t buf[512];
    if (len > sizeof buf) {
        len = sizeof buf;
    }
    if (mem_read(dbg->pid, addr, buf, len) < 0) {
        printf("Cannot read memory at 0x%llx\n", (unsigned long long)addr);
        return;
    }
    for (size_t i = 0; i < len; i++) {
        int bp = bp_find(dbg, addr + i);
        if (bp >= 0) {
            buf[i] = dbg->bps[bp].saved;
        }
    }
    for (size_t i = 0; i < len; i += 16) {
        printf("0x%016llx: ", (unsigned long long)(addr + i));
        for (size_t j = i; j < i + 16 && j < len; j++) {
            printf("%02x ", buf[j]);
        }
        printf("\n");
    }
}
