#!/bin/sh
cd "$(dirname "$0")/.." || exit 1

passed=0
failed=0

check() {
    name=$1; prog=$2; cmds=$3; shift 3
    out=$(printf "$cmds" | ./dbg $prog 2>&1)
    for want in "$@"; do
        case $want in
            "~"*) printf '%s\n' "$out" | grep -qE -- "${want#\~}" ;;
            *)    printf '%s\n' "$out" | grep -qF -- "$want" ;;
        esac
        if [ $? -ne 0 ]; then
            echo "FAIL $name: expected '$want'"
            printf '%s\n' "$out" | sed 's/^/    /'
            failed=$((failed + 1))
            return
        fi
    done
    passed=$((passed + 1))
}

check "run to exit" tests/hello 'c\n' \
    "hello from the test program" "Program exited with code 42"

check "stop at entry, step" tests/counter 's\ns\n' \
    "mov ecx, 0x5" "inc qword ptr [rip+0xff4]  # 0x402000"

check "registers" tests/counter 's\nregs\n' \
    "rcx 0x0000000000000005" "rip 0x0000000000401005"

check "breakpoint by address" tests/counter 'b 0x40100c\nc\nx 0x402000 8\nc\nx 0x402000 8\n' \
    "Breakpoint #0 at 0x40100c" "0x0000000000402000: 01 00" "0x0000000000402000: 02 00"

check "delete breakpoint" tests/counter 'b 0x40100c\nd 0\nbreaks\nc\n' \
    "No breakpoints." "Program exited with code 5"

check "write memory, set register" tests/counter 'b 0x40100c\nc\nwrite 0x402000 0x64\nset rcx 1\nc\n' \
    "Program exited with code 100"

check "breakpoint by label" tests/counter 'b _start.loop\nc\n' \
    "Breakpoint #0 at 0x401005" "<_start.loop>"

check "function list" tests/sample 'funcs\n' \
    "factorial" "sum_array" "main"

check "breakpoint by function" tests/sample 'b classify\nc\n' \
    "~^=> 0x[0-9a-f]+ <classify>:"

check "disassemble function" tests/sample 'dis factorial 8\n' \
    "push rbp" "mov rbp, rsp" "~j[a-z]+ 0x[0-9a-f]+ <factorial\+0x[0-9a-f]+>"

check "call stack in recursion" tests/sample 'b factorial\nc\nc\nc\nbt\n' \
    "~#0 +0x[0-9a-f]+ in factorial$" "~^#2 +0x[0-9a-f]+ in factorial\+" \
    "~^#3 +0x[0-9a-f]+ in main\+"

check "call stack inside function" tests/sample 'b factorial\nc\nc\nc\nc\nc\ns\ns\ns\ns\nbt\n' \
    "~#0 +0x[0-9a-f]+ in factorial\+" "~^#5 +0x[0-9a-f]+ in main\+"

check "unknown function" tests/sample 'b nosuch\n' \
    "No such address or function"

check "program output after breakpoints" tests/sample 'b factorial\nc\nd 0\nc\n' \
    "factorial=120 sum=14 checksum=220 classify=-14" "Program exited with code 0"

./tests/loop > /dev/null &
loop_pid=$!
sleep 1
if [ "$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)" = 0 ] || [ "$(id -u)" = 0 ]; then
    check "attach and detach" "-p $loop_pid" 'bt\nb tick\nc\nbt\ndetach\n' \
        "Attached to process $loop_pid" "in tick+" "in main+" "Breakpoint #0 at" \
        "Detached from process"
    sleep 1.5
    if kill -0 "$loop_pid" 2>/dev/null; then
        passed=$((passed + 1))
    else
        echo "FAIL process keeps running after detach"
        failed=$((failed + 1))
    fi
else
    echo "SKIP attach tests: ptrace_scope does not allow attaching (try: sudo make test)"
fi
kill "$loop_pid" 2>/dev/null

echo "debugger: $passed/$((passed + failed)) passed"
[ "$failed" = 0 ]
