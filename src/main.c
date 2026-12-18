#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "debugger.h"

static void usage(const char *prog) {
    fprintf(stderr, "usage: %s <program> [args...]\n", prog);
    fprintf(stderr, "       %s -p <pid>        attach to a running process\n", prog);
}

static int start_program(struct debugger *dbg, char **argv) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace(TRACEME)");
            _exit(127);
        }
        execv(argv[0], argv);
        perror("execv");
        _exit(127);
    }
    dbg->pid = pid;
    dbg->running = 1;
    if (dbg_wait(dbg) != 0) {
        return -1;
    }
    if (sym_load(&dbg->symbols, argv[0], pid) != 0) {
        printf("Warning: cannot read function names from '%s'\n", argv[0]);
    }
    printf("Started '%s' (pid %d), stopped at entry. Type 'help' for commands.\n",
           argv[0], pid);
    return 0;
}

static int attach_program(struct debugger *dbg, pid_t pid) {
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) {
        perror("ptrace(ATTACH)");
        if (errno == EPERM) {
            fprintf(stderr, "Hint: run with sudo, or allow it with\n"
                            "  echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope\n");
        }
        return -1;
    }
    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        perror("waitpid");
        return -1;
    }
    dbg->pid = pid;
    dbg->running = 1;
    dbg->attached = 1;

    char exe[64];
    snprintf(exe, sizeof exe, "/proc/%d/exe", pid);
    if (sym_load(&dbg->symbols, exe, pid) != 0) {
        printf("Warning: cannot read function names of process %d\n", pid);
    }
    printf("Attached to process %d. Type 'help' for commands.\n", pid);
    return 0;
}

int main(int argc, char **argv) {
    struct debugger dbg = {0};
    int rc;

    if (argc >= 3 && strcmp(argv[1], "-p") == 0) {
        rc = attach_program(&dbg, (pid_t)atoi(argv[2]));
    } else if (argc >= 2 && argv[1][0] != '-') {
        rc = start_program(&dbg, &argv[1]);
    } else {
        usage(argv[0]);
        return 1;
    }
    if (rc != 0) {
        return 1;
    }

    cmd_disassemble(&dbg, get_rip(dbg.pid), 1);
    dbg_repl(&dbg);
    sym_free(&dbg.symbols);
    return 0;
}
