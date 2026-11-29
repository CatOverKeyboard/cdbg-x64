// Reading and changing registers of the traced process.

#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>

#include "debugger.h"

// Name -> position of the register inside struct user_regs_struct.
static const struct {
    const char *name;
    size_t offset;
} reg_table[] = {
    {"rax", offsetof(struct user_regs_struct, rax)},
    {"rbx", offsetof(struct user_regs_struct, rbx)},
    {"rcx", offsetof(struct user_regs_struct, rcx)},
    {"rdx", offsetof(struct user_regs_struct, rdx)},
    {"rsi", offsetof(struct user_regs_struct, rsi)},
    {"rdi", offsetof(struct user_regs_struct, rdi)},
    {"rbp", offsetof(struct user_regs_struct, rbp)},
    {"rsp", offsetof(struct user_regs_struct, rsp)},
    {"r8",  offsetof(struct user_regs_struct, r8)},
    {"r9",  offsetof(struct user_regs_struct, r9)},
    {"r10", offsetof(struct user_regs_struct, r10)},
    {"r11", offsetof(struct user_regs_struct, r11)},
    {"r12", offsetof(struct user_regs_struct, r12)},
    {"r13", offsetof(struct user_regs_struct, r13)},
    {"r14", offsetof(struct user_regs_struct, r14)},
    {"r15", offsetof(struct user_regs_struct, r15)},
    {"rip", offsetof(struct user_regs_struct, rip)},
    {"eflags", offsetof(struct user_regs_struct, eflags)},
};

static int find_reg(const char *name) {
    for (size_t i = 0; i < sizeof reg_table / sizeof reg_table[0]; i++) {
        if (strcmp(reg_table[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int reg_get(pid_t pid, const char *name, uint64_t *value) {
    int i = find_reg(name);
    struct user_regs_struct r;
    if (i < 0 || ptrace(PTRACE_GETREGS, pid, NULL, &r) < 0) {
        return -1;
    }
    memcpy(value, (char *)&r + reg_table[i].offset, sizeof *value);
    return 0;
}

int reg_set(pid_t pid, const char *name, uint64_t value) {
    int i = find_reg(name);
    struct user_regs_struct r;
    if (i < 0 || ptrace(PTRACE_GETREGS, pid, NULL, &r) < 0) {
        return -1;
    }
    memcpy((char *)&r + reg_table[i].offset, &value, sizeof value);
    return ptrace(PTRACE_SETREGS, pid, NULL, &r) < 0 ? -1 : 0;
}

uint64_t get_rip(pid_t pid) {
    uint64_t rip = 0;
    reg_get(pid, "rip", &rip);
    return rip;
}

void set_rip(pid_t pid, uint64_t rip) {
    reg_set(pid, "rip", rip);
}

void cmd_regs(struct debugger *dbg) {
    struct user_regs_struct r;
    if (ptrace(PTRACE_GETREGS, dbg->pid, NULL, &r) < 0) {
        perror("ptrace(GETREGS)");
        return;
    }
    printf("rax 0x%016llx  rbx 0x%016llx  rcx 0x%016llx\n", r.rax, r.rbx, r.rcx);
    printf("rdx 0x%016llx  rsi 0x%016llx  rdi 0x%016llx\n", r.rdx, r.rsi, r.rdi);
    printf("rbp 0x%016llx  rsp 0x%016llx  r8  0x%016llx\n", r.rbp, r.rsp, r.r8);
    printf("r9  0x%016llx  r10 0x%016llx  r11 0x%016llx\n", r.r9, r.r10, r.r11);
    printf("r12 0x%016llx  r13 0x%016llx  r14 0x%016llx\n", r.r12, r.r13, r.r14);
    printf("r15 0x%016llx  rip 0x%016llx  eflags 0x%llx\n", r.r15, r.rip, r.eflags);
}
