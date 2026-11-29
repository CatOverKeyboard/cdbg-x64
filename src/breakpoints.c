// Software breakpoints.
//
// A breakpoint replaces the first byte of an instruction with 0xCC (int3).
// When the CPU executes int3 the process gets SIGTRAP and stops, with rip
// pointing one byte AFTER the breakpoint. To continue, we put the original
// byte back, move rip back by one, execute that single instruction, and
// write 0xCC again so the breakpoint stays active.

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/ptrace.h>

#include "debugger.h"

#define INT3 0xCC

int bp_find(const struct debugger *dbg, uint64_t addr) {
    for (int i = 0; i < MAX_BREAKPOINTS; i++) {
        if (dbg->bps[i].used && dbg->bps[i].addr == addr) {
            return i;
        }
    }
    return -1;
}

int bp_add(struct debugger *dbg, uint64_t addr) {
    if (bp_find(dbg, addr) >= 0) {
        printf("Breakpoint at 0x%llx already exists\n", (unsigned long long)addr);
        return -1;
    }
    for (int i = 0; i < MAX_BREAKPOINTS; i++) {
        if (!dbg->bps[i].used) {
            uint8_t orig;
            if (mem_read(dbg->pid, addr, &orig, 1) < 0) {
                printf("Cannot read memory at 0x%llx\n", (unsigned long long)addr);
                return -1;
            }
            uint8_t int3 = INT3;
            if (mem_write(dbg->pid, addr, &int3, 1) < 0) {
                printf("Cannot write memory at 0x%llx\n", (unsigned long long)addr);
                return -1;
            }
            dbg->bps[i] = (struct breakpoint){ .addr = addr, .saved = orig, .used = 1 };
            return i;
        }
    }
    printf("Too many breakpoints (max %d)\n", MAX_BREAKPOINTS);
    return -1;
}

int bp_remove(struct debugger *dbg, int index) {
    if (index < 0 || index >= MAX_BREAKPOINTS || !dbg->bps[index].used) {
        return -1;
    }
    mem_write(dbg->pid, dbg->bps[index].addr, &dbg->bps[index].saved, 1);
    dbg->bps[index].used = 0;
    return 0;
}

void bp_list(const struct debugger *dbg) {
    int any = 0;
    for (int i = 0; i < MAX_BREAKPOINTS; i++) {
        if (dbg->bps[i].used) {
            printf("  #%d  0x%llx\n", i, (unsigned long long)dbg->bps[i].addr);
            any = 1;
        }
    }
    if (!any) {
        puts("No breakpoints.");
    }
}

int bp_handle_hit(struct debugger *dbg) {
    uint64_t rip = get_rip(dbg->pid);
    int i = bp_find(dbg, rip - 1);
    if (i >= 0) {
        set_rip(dbg->pid, rip - 1);
    }
    return i;
}

int bp_step_over(struct debugger *dbg) {
    uint64_t rip = get_rip(dbg->pid);
    int i = bp_find(dbg, rip);
    if (i < 0) {
        return 0;   // not on a breakpoint, nothing to do
    }
    // Put the original byte back and execute one instruction.
    mem_write(dbg->pid, rip, &dbg->bps[i].saved, 1);
    ptrace(PTRACE_SINGLESTEP, dbg->pid, NULL, (void *)(long)dbg->pending_signal);
    dbg->pending_signal = 0;
    if (dbg_wait(dbg) != 0) {
        return -1;
    }
    // Re-insert int3.
    uint8_t int3 = INT3;
    mem_write(dbg->pid, rip, &int3, 1);
    return 0;
}
