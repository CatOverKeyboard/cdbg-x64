#ifndef DEBUGGER_H
#define DEBUGGER_H

#include <stdint.h>
#include <sys/types.h>

#define MAX_BREAKPOINTS 64

struct breakpoint {
    uint64_t addr;      // where the breakpoint is
    uint8_t  saved;     // original byte replaced by int3 (0xCC)
    int      used;      // slot is taken
};

struct debugger {
    pid_t pid;          // traced process
    int running;        // 1 while the process exists
    int pending_signal; // signal to deliver on the next continue/step (0 = none)
    struct breakpoint bps[MAX_BREAKPOINTS];
};

// ---- core (debugger.c) ----
// Wait for the traced process to stop or exit and report why.
// Returns 0 if it stopped, -1 if it exited or an error happened.
int  dbg_wait(struct debugger *dbg);
void dbg_repl(struct debugger *dbg);
void cmd_step(struct debugger *dbg);
void cmd_continue(struct debugger *dbg);

// ---- breakpoints (breakpoints.c) ----
int  bp_add(struct debugger *dbg, uint64_t addr);     // returns index or -1
int  bp_remove(struct debugger *dbg, int index);      // returns 0 or -1
int  bp_find(const struct debugger *dbg, uint64_t addr);
void bp_list(const struct debugger *dbg);
// If the process is stopped right after hitting int3, move rip back
// to the breakpoint address. Returns the breakpoint index or -1.
int  bp_handle_hit(struct debugger *dbg);
// If rip is on a breakpoint, execute that one original instruction
// and put int3 back. Returns 0 on success, -1 if the process exited.
int  bp_step_over(struct debugger *dbg);

// ---- memory, disassembly and registers (memory.c, registers.c) ----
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

#endif
