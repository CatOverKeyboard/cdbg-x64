#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#include "debugger.h"

int dbg_wait(struct debugger *dbg) {
    int status;
    if (waitpid(dbg->pid, &status, 0) < 0) {
        perror("waitpid");
        dbg->running = 0;
        return -1;
    }
    if (WIFEXITED(status)) {
        printf("Program exited with code %d\n", WEXITSTATUS(status));
        dbg->running = 0;
        return -1;
    }
    if (WIFSIGNALED(status)) {
        printf("Program killed by signal %d (%s)\n",
               WTERMSIG(status), strsignal(WTERMSIG(status)));
        dbg->running = 0;
        return -1;
    }
    if (WIFSTOPPED(status)) {
        int sig = WSTOPSIG(status);
        if (sig != SIGTRAP) {
            printf("Program received signal %d (%s) at 0x%llx\n",
                   sig, strsignal(sig), (unsigned long long)get_rip(dbg->pid));
            dbg->pending_signal = sig;
        }
    }
    return 0;
}

void cmd_step(struct debugger *dbg) {
    uint64_t rip = get_rip(dbg->pid);
    if (bp_find(dbg, rip) >= 0) {
        if (bp_step_over(dbg) != 0) {
            return;
        }
    } else {
        ptrace(PTRACE_SINGLESTEP, dbg->pid, NULL, (void *)(long)dbg->pending_signal);
        dbg->pending_signal = 0;
        if (dbg_wait(dbg) != 0) {
            return;
        }
    }
    cmd_disassemble(dbg, get_rip(dbg->pid), 1);
}

void cmd_continue(struct debugger *dbg) {
    if (bp_step_over(dbg) != 0) {
        return;
    }
    if (ptrace(PTRACE_CONT, dbg->pid, NULL, (void *)(long)dbg->pending_signal) < 0) {
        perror("ptrace(CONT)");
        return;
    }
    dbg->pending_signal = 0;
    if (dbg_wait(dbg) != 0) {
        return;
    }
    int i = bp_handle_hit(dbg);
    if (i >= 0) {
        printf("Breakpoint #%d at 0x%llx\n", i, (unsigned long long)dbg->bps[i].addr);
    }
    cmd_disassemble(dbg, get_rip(dbg->pid), 1);
}

void cmd_detach(struct debugger *dbg) {
    for (int i = 0; i < MAX_BREAKPOINTS; i++) {
        bp_remove(dbg, i);
    }
    if (ptrace(PTRACE_DETACH, dbg->pid, NULL, (void *)(long)dbg->pending_signal) < 0) {
        perror("ptrace(DETACH)");
        return;
    }
    printf("Detached from process %d\n", dbg->pid);
    dbg->running = 0;
}

static void help(void) {
    puts("Commands:");
    puts("  regs                  show registers");
    puts("  bt                    show the call stack");
    puts("  set <reg> <value>     change a register, e.g. set rax 5");
    puts("  step | s              execute one instruction");
    puts("  cont | c              continue until a breakpoint or exit");
    puts("  break | b <addr|name> set a breakpoint, e.g. b 0x401011 or b main");
    puts("  delete | d <n>        delete breakpoint #n");
    puts("  breaks                list breakpoints");
    puts("  funcs                 list functions of the program");
    puts("  x <addr> [n]          show n bytes of memory (default 16)");
    puts("  dis [addr|name] [n]   disassemble n instructions (default: 8 from rip)");
    puts("  write <addr> <byte>.. write bytes, e.g. write 0x402000 0x48 0x69");
    puts("  help                  show this list");
    puts("  detach                let the program run on and exit");
    puts("  quit | q              exit (kills the program, or detaches with -p)");
}

static int parse_u64(const char *s, uint64_t *out) {
    if (s == NULL) {
        return -1;
    }
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || *end != '\0' || end == s) {
        return -1;
    }
    *out = v;
    return 0;
}

static void run_command(struct debugger *dbg, char *line) {
    char *cmd = strtok(line, " \t");
    if (cmd == NULL) {
        return;
    }
    char *a1 = strtok(NULL, " \t");
    char *a2 = strtok(NULL, " \t");
    uint64_t addr, value;

    if (!strcmp(cmd, "regs")) {
        cmd_regs(dbg);
    } else if (!strcmp(cmd, "bt")) {
        cmd_backtrace(dbg);
    } else if (!strcmp(cmd, "detach")) {
        cmd_detach(dbg);
    } else if (!strcmp(cmd, "set")) {
        if (a1 == NULL || parse_u64(a2, &value) != 0) {
            puts("usage: set <reg> <value>");
        } else if (reg_set(dbg->pid, a1, value) != 0) {
            printf("Unknown register '%s'\n", a1);
        }
    } else if (!strcmp(cmd, "step") || !strcmp(cmd, "s")) {
        cmd_step(dbg);
    } else if (!strcmp(cmd, "cont") || !strcmp(cmd, "c")) {
        cmd_continue(dbg);
    } else if (!strcmp(cmd, "break") || !strcmp(cmd, "b")) {
        const struct symbol *sym = NULL;
        if (a1 && parse_u64(a1, &addr) != 0 && (sym = sym_by_name(&dbg->symbols, a1))) {
            addr = sym->addr;
        }
        if (a1 == NULL || (!sym && parse_u64(a1, &addr) != 0)) {
            puts(a1 ? "No such address or function. See 'funcs'."
                    : "usage: break <addr | function>");
        } else {
            int i = bp_add(dbg, addr);
            if (i >= 0) {
                printf("Breakpoint #%d set at 0x%llx\n", i, (unsigned long long)addr);
            }
        }
    } else if (!strcmp(cmd, "delete") || !strcmp(cmd, "d")) {
        if (parse_u64(a1, &value) != 0 || bp_remove(dbg, (int)value) != 0) {
            puts("usage: delete <n>  (see 'breaks')");
        }
    } else if (!strcmp(cmd, "breaks")) {
        bp_list(dbg);
    } else if (!strcmp(cmd, "funcs")) {
        sym_list(&dbg->symbols);
    } else if (!strcmp(cmd, "x")) {
        uint64_t n = 16;
        if (parse_u64(a1, &addr) != 0 || (a2 && parse_u64(a2, &n) != 0)) {
            puts("usage: x <addr> [n]");
        } else {
            cmd_examine(dbg, addr, (size_t)n);
        }
    } else if (!strcmp(cmd, "dis")) {
        uint64_t n = 8;
        addr = get_rip(dbg->pid);
        const struct symbol *sym = a1 ? sym_by_name(&dbg->symbols, a1) : NULL;
        if (sym) {
            addr = sym->addr;
        }
        if ((a1 && !sym && parse_u64(a1, &addr) != 0) || (a2 && parse_u64(a2, &n) != 0)) {
            puts("usage: dis [addr] [n]");
        } else {
            cmd_disassemble(dbg, addr, (int)n);
        }
    } else if (!strcmp(cmd, "write")) {
        uint8_t bytes[64];
        size_t count = 0;
        char *arg = a2;
        while (arg != NULL && count < sizeof bytes) {
            if (parse_u64(arg, &value) != 0 || value > 0xff) {
                count = 0;
                break;
            }
            bytes[count++] = (uint8_t)value;
            arg = strtok(NULL, " \t");
        }
        if (parse_u64(a1, &addr) != 0 || count == 0) {
            puts("usage: write <addr> <byte> [byte...]   (bytes as 0x48 or 72)");
        } else if (mem_write(dbg->pid, addr, bytes, count) != 0) {
            printf("Cannot write memory at 0x%llx\n", (unsigned long long)addr);
        }
    } else if (!strcmp(cmd, "help")) {
        help();
    } else {
        printf("Unknown command '%s'. Type 'help'.\n", cmd);
    }
}

void dbg_repl(struct debugger *dbg) {
    char line[256];
    while (dbg->running) {
        printf("(dbg) ");
        fflush(stdout);
        if (!fgets(line, sizeof line, stdin)) {
            break;
        }
        line[strcspn(line, "\n")] = '\0';
        if (!strcmp(line, "quit") || !strcmp(line, "q")) {
            break;
        }
        run_command(dbg, line);
    }
    if (dbg->running && dbg->attached) {
        cmd_detach(dbg);
    } else if (dbg->running) {
        kill(dbg->pid, SIGKILL);
        waitpid(dbg->pid, NULL, 0);
    }
}
