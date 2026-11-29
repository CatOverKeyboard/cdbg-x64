; Test program for breakpoints and memory: adds 1 to a counter in memory
; five times, then exits with the counter's value as the exit code.
        global _start
        section .data
counter: dq 0

        section .text
_start:
        mov     rcx, 5
.loop:
        inc     qword [rel counter]     ; a good place for a breakpoint
        dec     rcx
        jnz     .loop

        mov     rax, 60                 ; exit
        mov     rdi, [rel counter]
        syscall
