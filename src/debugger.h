#ifndef DEBUGGER_H
#define DEBUGGER_H

#include <stdint.h>
#include <sys/types.h>

#define MAX_BREAKPOINTS 64

struct breakpoint {
    uint64_t addr;
    uint8_t  saved;
    int      used;
};

struct symbol {
    char *name;
    uint64_t addr;
    uint64_t size;
};

struct symtab {
    struct symbol *syms;
    size_t count;
    uint64_t base;
};

struct debugger {
    pid_t pid;
    int running;
    int pending_signal;
    int attached;
    struct breakpoint bps[MAX_BREAKPOINTS];
    struct symtab symbols;
};

int  dbg_wait(struct debugger *dbg);
void dbg_repl(struct debugger *dbg);
void cmd_step(struct debugger *dbg);
void cmd_continue(struct debugger *dbg);
void cmd_detach(struct debugger *dbg);

void cmd_backtrace(struct debugger *dbg);

int  bp_add(struct debugger *dbg, uint64_t addr);
int  bp_remove(struct debugger *dbg, int index);
int  bp_find(const struct debugger *dbg, uint64_t addr);
void bp_list(const struct debugger *dbg);
int  bp_handle_hit(struct debugger *dbg);
int  bp_step_over(struct debugger *dbg);

int  mem_read(pid_t pid, uint64_t addr, uint8_t *buf, size_t len);
int  mem_write(pid_t pid, uint64_t addr, const uint8_t *buf, size_t len);
int  mem_read_clean(struct debugger *dbg, uint64_t addr, uint8_t *buf, size_t len);
void cmd_examine(struct debugger *dbg, uint64_t addr, size_t len);
void cmd_disassemble(struct debugger *dbg, uint64_t addr, int count);
void cmd_regs(struct debugger *dbg);
int  reg_get(pid_t pid, const char *name, uint64_t *value);
int  reg_set(pid_t pid, const char *name, uint64_t value);
uint64_t get_rip(pid_t pid);
void     set_rip(pid_t pid, uint64_t rip);

int  sym_load(struct symtab *t, const char *path, pid_t pid);
const struct symbol *sym_by_name(const struct symtab *t, const char *name);
const struct symbol *sym_by_addr(const struct symtab *t, uint64_t addr);
void sym_format(const struct symtab *t, uint64_t addr, char *buf, size_t n);
void sym_list(const struct symtab *t);
void sym_free(struct symtab *t);

#endif
