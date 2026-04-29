/*
 * TALOS SC-CFG Tracer — ptrace-based syscall tracer for reinitialization window.
 * Traces a child process's syscalls and outputs the sequence + timing.
 *
 * Usage: ./tracer <max_syscalls> <binary> [args...]
 * Output (stdout): JSON with elapsed_ms, syscall_count, syscalls[], edges[]
 */
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>

#define MAX_SYSCALLS 8192
#define MAX_EDGES    8192

struct edge { long from; long to; };

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <max_syscalls> <binary> [args...]\n", argv[0]);
        return 1;
    }

    int max_sc = atoi(argv[1]);
    if (max_sc <= 0 || max_sc > MAX_SYSCALLS) max_sc = 500;

    struct timespec ts_start, ts_end;
    long syscalls[MAX_SYSCALLS];
    struct edge edges[MAX_EDGES];
    int sc_count = 0, edge_count = 0;

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }

    if (pid == 0) {
        /* Child: redirect stdout/stderr to /dev/null so only tracer writes to stdout */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) { _exit(1); }
        raise(SIGSTOP);
        execvp(argv[2], &argv[2]);
        _exit(1);
    }

    /* Parent: wait for child's initial SIGSTOP */
    int status;
    waitpid(pid, &status, 0);
    ptrace(PTRACE_SETOPTIONS, pid, NULL, (void*)(long)PTRACE_O_TRACESYSGOOD);

    clock_gettime(CLOCK_MONOTONIC, &ts_start);

    int in_syscall = 0;
    long prev_sc = -1;

    while (sc_count < max_sc) {
        if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) < 0) break;
        if (waitpid(pid, &status, 0) < 0) break;
        if (WIFEXITED(status) || WIFSIGNALED(status)) break;

        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            if (sig == (SIGTRAP | 0x80)) {
                if (!in_syscall) {
                    struct user_regs_struct regs;
                    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0) {
                        long nr = (long)regs.orig_rax;
                        syscalls[sc_count++] = nr;
                        if (prev_sc >= 0 && edge_count < MAX_EDGES) {
                            int dup = 0;
                            for (int i = 0; i < edge_count; i++) {
                                if (edges[i].from == prev_sc && edges[i].to == nr) { dup = 1; break; }
                            }
                            if (!dup) { edges[edge_count].from = prev_sc; edges[edge_count].to = nr; edge_count++; }
                        }
                        prev_sc = nr;
                    }
                    in_syscall = 1;
                } else {
                    in_syscall = 0;
                }
            } else if (sig != SIGTRAP) {
                ptrace(PTRACE_SYSCALL, pid, NULL, (void*)(long)sig);
                continue;
            }
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &ts_end);
    double elapsed_ms = (ts_end.tv_sec - ts_start.tv_sec) * 1000.0
                      + (ts_end.tv_nsec - ts_start.tv_nsec) / 1e6;

    /* Detach so the process can continue (for daemons like Redis) */
    ptrace(PTRACE_DETACH, pid, NULL, NULL);

    /* Output JSON */
    printf("{\"elapsed_ms\":%.3f,\"syscall_count\":%d,\"edge_count\":%d,\"pid\":%d,\"syscalls\":[",
           elapsed_ms, sc_count, edge_count, pid);
    for (int i = 0; i < sc_count; i++) printf("%s%ld", i?",":"", syscalls[i]);
    printf("],\"edges\":[");
    for (int i = 0; i < edge_count; i++)
        printf("%s[%ld,%ld]", i?",":"", edges[i].from, edges[i].to);
    printf("]}\n");

    return 0;
}
